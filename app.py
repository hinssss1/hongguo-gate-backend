#!/usr/bin/env python3
"""红果激活码后台服务（单文件，Python 3.8+ 标准库 + SQLite，零第三方依赖）

用法：
  python app.py hash-password              # 生成管理密码哈希（推荐写入 HG_ADMIN_PASSWORD_HASH）
  python app.py serve --host 0.0.0.0 --port 8787 --db data/codes.db
  python app.py add --count 5 --note "第一批"
  python app.py list
  python app.py stats
  python app.py                            # 无子命令时等价于 serve

环境变量（均可选，命令行参数优先）：
  HG_HOST / HG_PORT / HG_DB
  HG_ADMIN_USER / HG_ADMIN_PASSWORD_HASH / HG_ADMIN_PASSWORD（明文备用，启动时在内存中哈希）
  HG_SESSION_TTL / HG_RATE_LIMIT / HG_RATE_WINDOW / HG_TRUST_PROXY
"""
import argparse
import base64
import getpass
import hashlib
import hmac
import html
import json
import logging
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
from collections import defaultdict, deque
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
CHAR_CLASS = "[0-9ABCDEFGHJKMNPQRSTVWXYZ]"
DEFAULT_PROJECT = os.environ.get("HG_DEFAULT_PROJECT", "hongguo")

# 首次建库时写入的默认项目：(slug, 显示名, 码前缀, 校验盐)
PROJECT_SEEDS = (
    ("hongguo", "红果", "HG", "HG2026"),
    ("meiyou", "美柚", "MY", "MY2026"),
    ("llk", "连连看", "LLK", "LLK2026"),
)
SLUG_RE = re.compile(r"^[a-z0-9_-]{1,24}$")
PREFIX_RE = re.compile(r"^[A-Z0-9]{2,4}$")
ACTIVATE_PATH_RE = re.compile(r"^/api/([a-z0-9_-]{1,24})/activate$")
VERIFY_PATH_RE = re.compile(r"^/api/([a-z0-9_-]{1,24})/verify$")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB = os.path.join(BASE_DIR, "data", "codes.db")
DEFAULT_SESSION_TTL = 28800
PBKDF2_ITERATIONS = 240000

log = logging.getLogger("hongguo-gate")

SCHEMA = """
CREATE TABLE IF NOT EXISTS codes (
    code TEXT PRIMARY KEY,
    project TEXT NOT NULL DEFAULT 'hongguo',
    note TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    used_at INTEGER,
    device_id TEXT,
    token TEXT
);
CREATE INDEX IF NOT EXISTS idx_codes_created ON codes(created_at);
CREATE TABLE IF NOT EXISTS projects (
    slug TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    prefix TEXT NOT NULL,
    salt TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL
);
"""


# ---------------------------------------------------------------- 激活码算法

def code_re(prefix):
    return re.compile("^" + re.escape(prefix) + "-" + CHAR_CLASS + "{4}-" + CHAR_CLASS + "{4}$")


def checksum(block1, prefix="HG", salt="HG2026"):
    h = 0
    for ch in prefix + block1 + salt:
        h = (h * 31 + ord(ch)) & 0xFFFFFFFF
    return "".join(ALPHABET[(h >> (i * 5)) & 31] for i in range(4))


def gen_code(prefix="HG", salt="HG2026"):
    block = "".join(secrets.choice(ALPHABET) for _ in range(4))
    return "%s-%s-%s" % (prefix, block, checksum(block, prefix, salt))


CODE_RE = code_re("HG")


def normalize_code(value):
    if not isinstance(value, str):
        return ""
    return value.strip().upper()


# ---------------------------------------------------------------- 管理员密码

def hash_password(password, iterations=PBKDF2_ITERATIONS, salt=None):
    if salt is None:
        salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return "pbkdf2_sha256$%d$%s$%s" % (
        iterations,
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(dk).decode("ascii"),
    )


def _parse_password_hash(stored):
    if not isinstance(stored, str):
        return None
    try:
        algo, iter_s, salt_b64, hash_b64 = stored.split("$", 3)
        if algo != "pbkdf2_sha256":
            return None
        iterations = int(iter_s)
        if iterations < 10000 or iterations > 2000000:
            return None
        salt = base64.b64decode(salt_b64, validate=True)
        digest = base64.b64decode(hash_b64, validate=True)
        if len(salt) < 8 or len(digest) != 32:
            return None
        return iterations, salt, digest
    except Exception:
        return None


def is_valid_password_hash(stored):
    return _parse_password_hash(stored) is not None


def verify_password(password, stored):
    parsed = _parse_password_hash(stored)
    if parsed is None:
        return False
    iterations, salt, expected = parsed
    try:
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    except Exception:
        return False
    return hmac.compare_digest(dk, expected)


# ---------------------------------------------------------------- 数据库

def _ensure_schema(con):
    """老库升级：补 project 列 + 索引，并写入默认项目。"""
    cols = [r[1] for r in con.execute("PRAGMA table_info(codes)")]
    if "project" not in cols:
        con.execute("ALTER TABLE codes ADD COLUMN project TEXT NOT NULL DEFAULT 'hongguo'")
    con.execute("CREATE INDEX IF NOT EXISTS idx_codes_project ON codes(project, used_at)")
    now = int(time.time())
    for slug, name, prefix, salt in PROJECT_SEEDS:
        con.execute(
            "INSERT OR IGNORE INTO projects (slug, name, prefix, salt, enabled, created_at) "
            "VALUES (?, ?, ?, ?, 1, ?)",
            (slug, name, prefix, salt, now),
        )


def connect(db_path):
    parent = os.path.dirname(os.path.abspath(db_path))
    if parent and not os.path.isdir(parent):
        os.makedirs(parent, exist_ok=True)
    con = sqlite3.connect(db_path, timeout=15, isolation_level=None)
    con.execute("PRAGMA busy_timeout=5000")
    con.execute("PRAGMA journal_mode=WAL")
    con.executescript(SCHEMA)
    _ensure_schema(con)
    return con


def init_db(db_path):
    connect(db_path).close()


def list_projects(db_path):
    con = connect(db_path)
    try:
        return con.execute(
            "SELECT slug, name, prefix, salt, enabled, created_at FROM projects "
            "ORDER BY created_at, slug"
        ).fetchall()
    finally:
        con.close()


def get_project(db_path, slug):
    con = connect(db_path)
    try:
        return con.execute(
            "SELECT slug, name, prefix, salt, enabled, created_at FROM projects WHERE slug = ?",
            (slug,),
        ).fetchone()
    finally:
        con.close()


def create_project(db_path, slug, name, prefix, salt=None):
    con = connect(db_path)
    try:
        con.execute(
            "INSERT INTO projects (slug, name, prefix, salt, enabled, created_at) "
            "VALUES (?, ?, ?, ?, 1, ?)",
            (slug, name, prefix, salt or secrets.token_hex(4).upper(), int(time.time())),
        )
    finally:
        con.close()


def set_project_enabled(db_path, slug, enabled):
    con = connect(db_path)
    try:
        cur = con.execute(
            "UPDATE projects SET enabled = ? WHERE slug = ?",
            (1 if enabled else 0, slug),
        )
        return cur.rowcount == 1
    finally:
        con.close()


def _norm_device(value):
    if not isinstance(value, str):
        return ""
    return value.strip().lower()[:128]


def parse_devices(raw):
    """后台「绑定设备号」输入（每行一个，也接受逗号分隔）→ 去重保序的设备号列表（最多 500）。"""
    if raw is None:
        return []
    if isinstance(raw, (list, tuple)):
        text = "\n".join(str(x) for x in raw)
    else:
        text = str(raw)
    items = text.replace(",", "\n").splitlines()
    out = []
    for item in items:
        dev = _norm_device(item)
        if dev and dev not in out:
            out.append(dev)
    return out[:500]


def add_codes(db_path, count, note="", project=DEFAULT_PROJECT, devices=None):
    """devices 给出时：按下标为每个码绑定设备（一机一码，该码只能在这台设备上激活）。"""
    row = get_project(db_path, project)
    if row is None:
        raise ValueError("unknown project: %s" % project)
    prefix, salt = row[2], row[3]
    con = connect(db_path)
    now = int(time.time())
    out = []
    try:
        for i in range(count):
            bind = _norm_device(devices[i]) if devices and i < len(devices) else ""
            for _try in range(30):
                code = gen_code(prefix, salt)
                try:
                    con.execute(
                        "INSERT INTO codes (code, project, note, created_at, device_id) "
                        "VALUES (?, ?, ?, ?, ?)",
                        (code, project, (note or "")[:120], now, bind or None),
                    )
                    out.append(code)
                    break
                except sqlite3.IntegrityError:
                    continue
            else:
                raise RuntimeError("无法生成唯一激活码")
    finally:
        con.close()
    return out


def redeem(db_path, code, device_id, project=DEFAULT_PROJECT):
    """一次性核销：返回 (ok, message, token)。并发下只有一次能成功。
    发码时绑定了设备的码（device_id 非空），只有该设备能激活。"""
    device_id = _norm_device(device_id)
    con = sqlite3.connect(db_path, timeout=15, isolation_level=None)
    try:
        con.execute("PRAGMA busy_timeout=5000")
        con.execute("BEGIN IMMEDIATE")
        row = con.execute(
            "SELECT used_at, device_id FROM codes WHERE code = ? AND project = ?", (code, project)
        ).fetchone()
        if row is None:
            con.execute("ROLLBACK")
            return False, "激活码不存在", None
        if row[0] is not None:
            con.execute("ROLLBACK")
            return False, "该激活码已被使用", None
        if row[1] and row[1] != device_id:
            con.execute("ROLLBACK")
            return False, "该激活码与当前设备不匹配", None
        token = secrets.token_hex(16)
        now = int(time.time())
        cur = con.execute(
            "UPDATE codes SET used_at = ?, device_id = ?, token = ? "
            "WHERE code = ? AND project = ? AND used_at IS NULL "
            "AND (device_id IS NULL OR device_id = ?)",
            (now, device_id, token, code, project, device_id),
        )
        if cur.rowcount != 1:
            con.execute("ROLLBACK")
            return False, "该激活码已被使用", None
        con.execute("COMMIT")
        return True, "激活成功", token
    except Exception:
        try:
            con.execute("ROLLBACK")
        except Exception:
            pass
        raise
    finally:
        con.close()


def verify_code(db_path, code, device_id, token, project=DEFAULT_PROJECT):
    """联网校验：激活码是否由这台设备激活、凭证是否一致。只读，不消耗码。"""
    device_id = _norm_device(device_id)
    token = token.strip() if isinstance(token, str) else ""
    con = connect(db_path)
    try:
        row = con.execute(
            "SELECT used_at, device_id, token FROM codes WHERE code = ? AND project = ?",
            (code, project),
        ).fetchone()
    finally:
        con.close()
    if row is None:
        return False, "激活码不存在"
    if row[0] is None:
        return False, "该激活码尚未激活"
    if (row[1] or "") != device_id:
        return False, "该激活码已绑定其他设备"
    if not token or not row[2] or not hmac.compare_digest(str(row[2]), token):
        return False, "激活凭证无效"
    return True, "有效"


def reset_code(db_path, code, project=DEFAULT_PROJECT):
    """解绑：清空使用状态与设备绑定，让该码可以重新激活（换电脑用）。"""
    con = connect(db_path)
    try:
        cur = con.execute(
            "UPDATE codes SET used_at = NULL, device_id = NULL, token = NULL "
            "WHERE code = ? AND project = ?",
            (code, project),
        )
        return cur.rowcount == 1
    finally:
        con.close()


def delete_code(db_path, code, project=DEFAULT_PROJECT):
    """作废：删除激活码记录，之后激活与联网校验都会失败。"""
    con = connect(db_path)
    try:
        cur = con.execute("DELETE FROM codes WHERE code = ? AND project = ?", (code, project))
        return cur.rowcount == 1
    finally:
        con.close()


def list_codes(db_path, limit=200, project=None):
    con = connect(db_path)
    try:
        if project:
            return con.execute(
                "SELECT code, project, note, created_at, used_at, device_id, token FROM codes "
                "WHERE project = ? ORDER BY used_at IS NOT NULL, created_at DESC, code LIMIT ?",
                (project, limit),
            ).fetchall()
        return con.execute(
            "SELECT code, project, note, created_at, used_at, device_id, token FROM codes "
            "ORDER BY used_at IS NOT NULL, created_at DESC, code LIMIT ?",
            (limit,),
        ).fetchall()
    finally:
        con.close()


def stats(db_path, project=None):
    con = connect(db_path)
    try:
        if project:
            total = con.execute("SELECT COUNT(*) FROM codes WHERE project = ?", (project,)).fetchone()[0]
            used = con.execute(
                "SELECT COUNT(*) FROM codes WHERE project = ? AND used_at IS NOT NULL", (project,)
            ).fetchone()[0]
        else:
            total = con.execute("SELECT COUNT(*) FROM codes").fetchone()[0]
            used = con.execute("SELECT COUNT(*) FROM codes WHERE used_at IS NOT NULL").fetchone()[0]
    finally:
        con.close()
    return total, used, total - used


# ---------------------------------------------------------------- 限流 / 会话

class RateLimiter:
    def __init__(self, limit=30, window=60):
        self.limit = max(1, int(limit))
        self.window = max(1, int(window))
        self.hits = defaultdict(deque)
        self.lock = threading.Lock()

    def allow(self, key):
        now = time.time()
        with self.lock:
            q = self.hits[key]
            while q and now - q[0] > self.window:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(now)
            return True


class LoginThrottle:
    """同一 IP 在窗口内失败次数达到上限后暂时锁定登录。"""

    def __init__(self, max_failures=5, window=300):
        self.max_failures = max(1, int(max_failures))
        self.window = max(1, int(window))
        self.fails = defaultdict(deque)
        self.lock = threading.Lock()

    def _prune(self, q, now):
        while q and now - q[0] > self.window:
            q.popleft()

    def blocked(self, key):
        now = time.time()
        with self.lock:
            q = self.fails.get(key)
            if not q:
                return False
            self._prune(q, now)
            if not q:
                self.fails.pop(key, None)
                return False
            return len(q) >= self.max_failures

    def fail(self, key):
        now = time.time()
        with self.lock:
            q = self.fails[key]
            self._prune(q, now)
            q.append(now)

    def reset(self, key):
        with self.lock:
            self.fails.pop(key, None)


class SessionStore:
    def __init__(self, ttl=DEFAULT_SESSION_TTL):
        self.ttl = max(60, int(ttl))
        self.sessions = {}
        self.lock = threading.Lock()

    def _purge(self, now):
        for k in [k for k, v in self.sessions.items() if v["expires"] < now]:
            self.sessions.pop(k, None)

    def create(self):
        sid = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(24)
        now = time.time()
        with self.lock:
            self._purge(now)
            self.sessions[sid] = {"csrf": csrf, "expires": now + self.ttl}
        return sid, csrf

    def get(self, sid):
        if not sid:
            return None
        now = time.time()
        with self.lock:
            sess = self.sessions.get(sid)
            if not sess:
                return None
            if sess["expires"] < now:
                self.sessions.pop(sid, None)
                return None
            return {"csrf": sess["csrf"], "expires": sess["expires"]}

    def delete(self, sid):
        if not sid:
            return
        with self.lock:
            self.sessions.pop(sid, None)


# ---------------------------------------------------------------- HTTP

def fmt_time(ts):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)) if ts else "-"


def _safe_eq(a, b):
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


class Handler(BaseHTTPRequestHandler):
    server_version = "HGGate/1.2"
    db_path = DEFAULT_DB
    admin_user = "admin"
    admin_password_hash = ""
    session_store = SessionStore()
    login_throttle = LoginThrottle()
    limiter = RateLimiter()
    trust_proxy = False
    session_cookie = "hg_admin_session"

    # ---------- helpers

    def client_ip(self):
        if self.trust_proxy:
            xff = self.headers.get("X-Forwarded-For", "")
            if xff:
                return xff.split(",")[0].strip()
        return self.client_address[0]

    def _is_https(self):
        proto = self.headers.get("X-Forwarded-Proto", "")
        if proto:
            return proto.split(",")[0].strip().lower() == "https"
        return False

    def _common_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")

    def send_json(self, status, obj):
        data = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self._common_headers()
        self.end_headers()
        self.wfile.write(data)

    def send_html(self, status, text, set_cookie=None):
        data = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
        )
        if set_cookie:
            self.send_header("Set-Cookie", set_cookie)
        self._common_headers()
        self.end_headers()
        self.wfile.write(data)

    def send_redirect(self, location, set_cookie=None):
        self.send_response(303)
        self.send_header("Location", location)
        if set_cookie:
            self.send_header("Set-Cookie", set_cookie)
        self.send_header("Content-Length", "0")
        self._common_headers()
        self.end_headers()

    def read_body(self, max_len=4096):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None
        if length <= 0 or length > max_len:
            return None
        try:
            return self.rfile.read(length).decode("utf-8")
        except Exception:
            return None

    def _session_cookie(self, value, max_age):
        cookie = "%s=%s; Path=/admin; HttpOnly; SameSite=Strict; Max-Age=%d" % (
            self.session_cookie,
            value,
            max_age,
        )
        if self._is_https():
            cookie += "; Secure"
        return cookie

    def _cookie_value(self, name):
        raw = self.headers.get("Cookie", "")
        if not raw:
            return ""
        jar = SimpleCookie()
        try:
            jar.load(raw)
        except Exception:
            return ""
        morsel = jar.get(name)
        return morsel.value if morsel else ""

    def _current_session(self):
        sid = self._cookie_value(self.session_cookie)
        if not sid:
            return None, None, None
        sess = self.session_store.get(sid)
        if not sess:
            return None, None, None
        return sid, sess, sess["csrf"]

    def _admin_configured(self):
        return bool(self.admin_password_hash)

    # ---------- GET

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/healthz":
            self.send_json(200, {"ok": True, "service": "hongguo-gate", "time": int(time.time())})
            return
        if path == "/admin":
            if not self._admin_configured():
                self.send_html(404, "<h3>404</h3>")
                return
            _sid, sess, csrf = self._current_session()
            if not sess:
                self.send_redirect("/admin/login")
                return
            project = parse_qs(parsed.query).get("p", [""])[0].strip().lower()
            self.send_html(200, self._admin_page(csrf, project))
            return
        if path == "/admin/login":
            if not self._admin_configured():
                self.send_html(404, "<h3>404</h3>")
                return
            _sid, sess, _csrf = self._current_session()
            if sess:
                self.send_redirect("/admin")
                return
            self.send_html(200, self._login_page())
            return
        self.send_json(404, {"ok": False, "message": "not found"})

    # ---------- POST

    def do_POST(self):
        path = urlparse(self.path).path
        m = ACTIVATE_PATH_RE.match(path)
        mv = VERIFY_PATH_RE.match(path)
        if path == "/api/activate":
            self._handle_activate(DEFAULT_PROJECT)
        elif m:
            self._handle_activate(m.group(1))
        elif path == "/api/verify":
            self._handle_verify(DEFAULT_PROJECT)
        elif mv:
            self._handle_verify(mv.group(1))
        elif path == "/admin/login":
            self._handle_admin_login()
        elif path == "/admin/logout":
            self._handle_admin_logout()
        elif path == "/admin/add":
            self._handle_admin_add()
        elif path == "/admin/reset":
            self._handle_admin_reset()
        elif path == "/admin/delete":
            self._handle_admin_delete()
        elif path == "/admin/project/add":
            self._handle_admin_project_add()
        elif path == "/admin/project/toggle":
            self._handle_admin_project_toggle()
        else:
            self.send_json(404, {"ok": False, "message": "not found"})

    def _handle_activate(self, project=DEFAULT_PROJECT):
        row = get_project(self.db_path, project)
        if row is None:
            self.send_json(404, {"ok": False, "message": "项目不存在"})
            return
        if not row[4]:
            self.send_json(403, {"ok": False, "message": "该项目已停用"})
            return
        ip = self.client_ip()
        if not self.limiter.allow(project + "|" + ip):
            self.send_json(429, {"ok": False, "message": "请求过于频繁，请稍后再试"})
            return
        raw = self.read_body(4096)
        if raw is None:
            self.send_json(400, {"ok": False, "message": "请求格式不正确"})
            return
        try:
            payload = json.loads(raw)
        except Exception:
            self.send_json(400, {"ok": False, "message": "请求格式不正确"})
            return
        if not isinstance(payload, dict):
            self.send_json(400, {"ok": False, "message": "请求格式不正确"})
            return
        code = normalize_code(payload.get("code"))
        device_id = payload.get("device_id")
        if not isinstance(device_id, str):
            device_id = ""
        device_id = device_id.strip()[:128]
        if not code_re(row[2]).match(code):
            self._log_attempt(ip, code, "bad_format")
            self.send_json(200, {"ok": False, "message": "激活码格式不正确"})
            return
        ok, message, token = redeem(self.db_path, code, device_id, project)
        self._log_attempt(ip, code, "ok" if ok else message)
        if ok:
            self.send_json(200, {"ok": True, "message": message, "token": token})
        else:
            self.send_json(200, {"ok": False, "message": message})

    def _handle_verify(self, project=DEFAULT_PROJECT):
        row = get_project(self.db_path, project)
        if row is None:
            self.send_json(404, {"ok": False, "message": "项目不存在"})
            return
        if not row[4]:
            self.send_json(403, {"ok": False, "message": "该项目已停用"})
            return
        ip = self.client_ip()
        if not self.limiter.allow(project + "|verify|" + ip):
            self.send_json(429, {"ok": False, "message": "请求过于频繁，请稍后再试"})
            return
        raw = self.read_body(4096)
        if raw is None:
            self.send_json(400, {"ok": False, "message": "请求格式不正确"})
            return
        try:
            payload = json.loads(raw)
        except Exception:
            self.send_json(400, {"ok": False, "message": "请求格式不正确"})
            return
        if not isinstance(payload, dict):
            self.send_json(400, {"ok": False, "message": "请求格式不正确"})
            return
        code = normalize_code(payload.get("code"))
        device_id = payload.get("device_id")
        token = payload.get("token")
        if not isinstance(device_id, str):
            device_id = ""
        if not isinstance(token, str):
            token = ""
        if not code_re(row[2]).match(code):
            self.send_json(200, {"ok": False, "message": "激活码格式不正确"})
            return
        ok, message = verify_code(self.db_path, code, device_id.strip()[:128], token, project)
        if ok:
            self.send_json(200, {"ok": True, "message": message})
        else:
            self.send_json(200, {"ok": False, "message": message})

    # ---------- admin auth

    def _handle_admin_login(self):
        if not self._admin_configured():
            self.send_html(404, "<h3>404</h3>")
            return
        ip = self.client_ip()
        if self.login_throttle.blocked(ip):
            self.send_html(429, self._login_page("尝试次数过多，请稍后再试"))
            return
        raw = self.read_body(4096)
        if raw is None:
            self.send_html(400, self._login_page("请求格式不正确"))
            return
        form = parse_qs(raw, keep_blank_values=True)
        username = form.get("username", [""])[0]
        password = form.get("password", [""])[0]
        if len(username) > 128 or len(password) > 1024:
            self.login_throttle.fail(ip)
            self.send_html(401, self._login_page("用户名或密码错误"))
            return
        user_ok = hmac.compare_digest(username.encode("utf-8"), self.admin_user.encode("utf-8"))
        pw_ok = verify_password(password, self.admin_password_hash)
        if user_ok and pw_ok:
            self.login_throttle.reset(ip)
            sid, _csrf = self.session_store.create()
            log.info("admin login ok ip=%s user=%s", ip, username)
            self.send_redirect("/admin", self._session_cookie(sid, self.session_store.ttl))
            return
        self.login_throttle.fail(ip)
        log.warning("admin login failed ip=%s", ip)
        self.send_html(401, self._login_page("用户名或密码错误"))

    def _handle_admin_logout(self):
        if not self._admin_configured():
            self.send_html(404, "<h3>404</h3>")
            return
        sid, sess, csrf = self._current_session()
        if not sess:
            self.send_redirect("/admin/login")
            return
        raw = self.read_body(4096) or ""
        form = parse_qs(raw, keep_blank_values=True)
        if not _safe_eq(form.get("csrf", [""])[0], csrf):
            self.send_html(403, self._page("请求被拒绝", "<p>CSRF 校验失败。</p>"))
            return
        self.session_store.delete(sid)
        log.info("admin logout ip=%s", self.client_ip())
        self.send_redirect("/admin/login", self._session_cookie("", 0))

    def _handle_admin_add(self):
        if not self._admin_configured():
            self.send_html(404, "<h3>404</h3>")
            return
        _sid, sess, csrf = self._current_session()
        if not sess:
            self.send_redirect("/admin/login")
            return
        raw = self.read_body(8192)
        if raw is None:
            self.send_html(400, self._page("请求错误", "<p>请求体为空或过大。</p>"))
            return
        form = parse_qs(raw, keep_blank_values=True)
        if not _safe_eq(form.get("csrf", [""])[0], csrf):
            self.send_html(403, self._page("请求被拒绝", "<p>CSRF 校验失败，请刷新页面后重试。</p>"))
            return
        note = form.get("note", [""])[0]
        project = form.get("project", [""])[0].strip().lower() or DEFAULT_PROJECT
        prow = get_project(self.db_path, project)
        if prow is None:
            self.send_html(400, self._page("参数错误", "<p>项目不存在。</p>"))
            return
        devices = parse_devices(form.get("devices", []))
        if devices:
            count = len(devices)
        else:
            try:
                count = int(form.get("count", ["1"])[0])
            except ValueError:
                self.send_html(400, self._page("参数错误", "<p>数量必须是数字。</p>"))
                return
            if count < 1 or count > 500:
                self.send_html(400, self._page("参数错误", "<p>单次数量限制 1~500。</p>"))
                return
        codes = add_codes(self.db_path, count, note.strip()[:120], project, devices or None)
        log.info("admin added %d codes project=%s bound=%d", len(codes), project, len(devices))
        block = html.escape("\n".join(codes))
        if devices:
            pairs = "\n".join("%s  ->  %s" % (c, d) for c, d in zip(codes, devices))
            tail = "<p>一机一码：每个激活码只绑定上面那台设备，其它设备激活会提示「该激活码与当前设备不匹配」；用过一次即失效。</p>"
            block = html.escape(pairs)
        else:
            tail = "<p>每个激活码只能成功使用一次，请妥善保存。</p>"
        body = (
            "<h3>已为「%s」生成 %d 个激活码</h3>"
            "<pre id=\"codes\" style=\"background:#f4f4f4;padding:12px;border-radius:6px;font-size:16px\">%s</pre>"
            "%s"
            "<p><a href=\"/admin?p=%s\">返回管理页</a></p>"
        ) % (html.escape(prow[1]), len(codes), block, tail, html.escape(project))
        self.send_html(200, self._page("生成成功", body))

    def _handle_admin_reset(self):
        got = self._admin_form_ok()
        if got is None:
            return
        _csrf, form = got
        code = normalize_code(form.get("code", [""])[0])
        project = form.get("project", [""])[0].strip().lower() or DEFAULT_PROJECT
        if not reset_code(self.db_path, code, project):
            self.send_html(404, self._page("参数错误", "<p>激活码不存在。</p>"))
            return
        log.info("admin reset code=%s project=%s", code, project)
        self.send_redirect("/admin?p=" + project)

    def _handle_admin_delete(self):
        got = self._admin_form_ok()
        if got is None:
            return
        _csrf, form = got
        code = normalize_code(form.get("code", [""])[0])
        project = form.get("project", [""])[0].strip().lower() or DEFAULT_PROJECT
        if not delete_code(self.db_path, code, project):
            self.send_html(404, self._page("参数错误", "<p>激活码不存在。</p>"))
            return
        log.info("admin delete code=%s project=%s", code, project)
        self.send_redirect("/admin?p=" + project)

    def _admin_form_ok(self):
        """校验管理员登录 + CSRF，返回 (csrf, form) 或 None（已发送响应）。"""
        if not self._admin_configured():
            self.send_html(404, "<h3>404</h3>")
            return None
        _sid, sess, csrf = self._current_session()
        if not sess:
            self.send_redirect("/admin/login")
            return None
        raw = self.read_body(8192)
        if raw is None:
            self.send_html(400, self._page("请求错误", "<p>请求体为空或过大。</p>"))
            return None
        form = parse_qs(raw, keep_blank_values=True)
        if not _safe_eq(form.get("csrf", [""])[0], csrf):
            self.send_html(403, self._page("请求被拒绝", "<p>CSRF 校验失败，请刷新页面后重试。</p>"))
            return None
        return csrf, form

    def _handle_admin_project_add(self):
        got = self._admin_form_ok()
        if got is None:
            return
        _csrf, form = got
        name = form.get("name", [""])[0].strip()[:40]
        slug = form.get("slug", [""])[0].strip().lower()
        prefix = form.get("prefix", [""])[0].strip().upper()
        if not name or not SLUG_RE.match(slug):
            self.send_html(400, self._page("参数错误", "<p>项目名称必填，slug 只能用小写字母、数字、- 和 _（1~24 位）。</p>"))
            return
        if not PREFIX_RE.match(prefix):
            self.send_html(400, self._page("参数错误", "<p>码前缀只能是 2~4 位大写字母或数字。</p>"))
            return
        projects = list_projects(self.db_path)
        if any(p[0] == slug for p in projects):
            self.send_html(400, self._page("参数错误", "<p>slug 已存在。</p>"))
            return
        if any(p[2] == prefix for p in projects):
            self.send_html(400, self._page("参数错误", "<p>码前缀已被其它项目使用。</p>"))
            return
        create_project(self.db_path, slug, name, prefix)
        log.info("admin created project slug=%s prefix=%s", slug, prefix)
        self.send_redirect("/admin?p=" + slug)

    def _handle_admin_project_toggle(self):
        got = self._admin_form_ok()
        if got is None:
            return
        _csrf, form = got
        slug = form.get("slug", [""])[0].strip().lower()
        enabled = form.get("enabled", ["0"])[0] == "1"
        if not set_project_enabled(self.db_path, slug, enabled):
            self.send_html(400, self._page("参数错误", "<p>项目不存在。</p>"))
            return
        log.info("admin toggled project slug=%s enabled=%s", slug, enabled)
        self.send_redirect("/admin?p=" + slug)

    # ---------- logging

    def _log_attempt(self, ip, code, result):
        masked = code[:5] + "***" + code[-2:] if len(code) > 8 else code
        log.info("activate ip=%s code=%s result=%s", ip, masked, result)

    def log_message(self, fmt, *args):
        return

    # ---------- HTML

    def _page(self, title, body):
        return (
            "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            "<title>%s</title>"
            "<style>body{font-family:-apple-system,'Segoe UI',sans-serif;max-width:960px;margin:24px auto;padding:0 16px;color:#222}"
            "input{padding:6px 8px;margin:4px 6px 4px 0;border:1px solid #bbb;border-radius:4px}"
            "input[type=text],input[type=password]{width:220px;box-sizing:border-box}"
            "button{padding:7px 14px;border:0;border-radius:4px;background:#d93a2b;color:#fff;cursor:pointer}"
            "table{border-collapse:collapse;width:100%%;font-size:14px}td,th{border:1px solid #e3e3e3;padding:6px;text-align:left}"
            "th{background:#fafafa}code{font-size:14px}</style></head><body>"
            "<h2>激活码后台</h2>%s</body></html>"
        ) % (html.escape(title), body)

    def _login_page(self, error=""):
        err = ("<p style=\"color:#c62828\">%s</p>" % html.escape(error)) if error else ""
        body = (
            "<h3>管理员登录</h3>%s"
            "<form method=\"post\" action=\"/admin/login\">"
            "<div><input type=\"text\" name=\"username\" placeholder=\"用户名\" autocomplete=\"username\" required></div>"
            "<div><input type=\"password\" name=\"password\" placeholder=\"密码\" autocomplete=\"current-password\" required></div>"
            "<button type=\"submit\">登录</button></form>"
        ) % err
        return self._page("管理员登录", body)

    def _admin_page(self, csrf, project=""):
        projects = list_projects(self.db_path)
        if project and not any(p[0] == project for p in projects):
            project = ""
        if project:
            total, used, unused = stats(self.db_path, project)
        else:
            total, used, unused = stats(self.db_path)
        rows = list_codes(self.db_path, 300, project or None)
        trs = []
        csrf_attr = html.escape(csrf, quote=True)
        for code, proj, note, created_at, used_at, device_id, _token in rows:
            state = "<b style=\"color:#c62828\">已使用</b>" if used_at else "<b style=\"color:#2e7d32\">未使用</b>"
            dev = html.escape(device_id or "")
            if dev and not used_at:
                dev += " <span style=\"color:#888\">（已绑定）</span>"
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
                % (csrf_attr, c_attr, p_attr, csrf_attr, c_attr, p_attr)
            )
            trs.append(
                "<tr><td><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
                % (
                    html.escape(code), html.escape(proj or ""), state, html.escape(note or ""),
                    html.escape(fmt_time(used_at)), dev,
                    html.escape(fmt_time(created_at)), act,
                )
            )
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
                % (csrf_attr, slug, "0" if enabled else "1", "停用" if enabled else "启用")
            )
            proj_rows.append(
                '<li><b>%s</b>（%s）前缀 <code>%s</code> · %s · <a href="/admin?p=%s">查看</a> %s</li>' % (
                    html.escape(name), html.escape(slug), html.escape(prefix),
                    "启用中" if enabled else '<b style="color:#c62828">已停用</b>', slug, toggle))
        body = (
            "<p>项目：" + " ｜ ".join(tabs) + "</p>"
            "<p>总数 <b>%d</b> ｜ 已使用 <b>%d</b> ｜ 未使用 <b>%d</b></p>"
            "<form method=\"post\" action=\"/admin/add\">"
            "<input type=\"hidden\" name=\"csrf\" value=\"%s\">"
            "项目 <select name=\"project\">%s</select> "
            "数量 <input type=\"number\" name=\"count\" value=\"5\" min=\"1\" max=\"500\" style=\"width:90px\">"
            "备注 <input type=\"text\" name=\"note\" placeholder=\"批次说明\" maxlength=\"120\">"
            "<div>绑定设备号（选填；留空则首次激活的设备自动绑定，一码一机）<br>"
            "<textarea name=\"devices\" rows=\"2\" style=\"width:100%%;max-width:640px;padding:6px;border:1px solid #bbb;border-radius:4px\" "
            "placeholder=\"每行一个设备号（也可留空）\"></textarea></div>"
            "<button type=\"submit\">生成激活码</button></form>"
            "<form method=\"post\" action=\"/admin/logout\" style=\"margin:12px 0\">"
            "<input type=\"hidden\" name=\"csrf\" value=\"%s\">"
            "<button type=\"submit\" style=\"background:#666\">退出登录</button></form>"
            "<h3>最近 300 个激活码</h3>"
            "<table><tr><th>激活码</th><th>项目</th><th>状态</th><th>备注</th><th>使用时间</th><th>绑定/使用设备</th><th>创建时间</th><th>操作</th></tr>%s</table>"
            "<h3>项目</h3><ul style=\"padding-left:18px\">%s</ul>"
            "<h3>新建项目</h3>"
            "<form method=\"post\" action=\"/admin/project/add\">"
            "<input type=\"hidden\" name=\"csrf\" value=\"%s\">"
            "名称 <input type=\"text\" name=\"name\" placeholder=\"如：美柚\" maxlength=\"40\" style=\"width:140px\" required>"
            "slug <input type=\"text\" name=\"slug\" placeholder=\"meiyou\" maxlength=\"24\" style=\"width:110px\" required>"
            "码前缀 <input type=\"text\" name=\"prefix\" placeholder=\"MY\" maxlength=\"4\" style=\"width:70px\" required>"
            "<button type=\"submit\">新建项目</button></form>"
            "<p style=\"color:#888;font-size:12px\">提示：新项目的激活接口为 /api/&lt;slug&gt;/activate，校验接口为 /api/&lt;slug&gt;/verify；"
            "解绑=清空设备绑定和使用状态（允许重新激活，换电脑用）；作废=删除该码，客户端联网校验立即失效。生产环境请通过 HTTPS 访问管理页。</p>"
        ) % (total, used, unused, csrf_attr, "".join(opts), csrf_attr, "".join(trs),
             "".join(proj_rows), csrf_attr)
        return self._page("激活码管理", body)


# ---------------------------------------------------------------- 服务与 CLI

def make_server(host, port, db_path, admin_user="admin", admin_password_hash="", rate_limit=30,
                rate_window=60, trust_proxy=False, session_ttl=DEFAULT_SESSION_TTL,
                login_max_failures=5, login_window=300):
    init_db(db_path)
    if admin_password_hash and not is_valid_password_hash(admin_password_hash):
        raise ValueError("invalid admin password hash")
    Handler.db_path = db_path
    Handler.admin_user = admin_user or "admin"
    Handler.admin_password_hash = admin_password_hash or ""
    Handler.session_store = SessionStore(session_ttl)
    Handler.login_throttle = LoginThrottle(login_max_failures, login_window)
    Handler.limiter = RateLimiter(rate_limit, rate_window)
    Handler.trust_proxy = bool(trust_proxy)
    return ThreadingHTTPServer((host, port), Handler)


def env_bool(name):
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


def cmd_serve(args):
    db = args.db or os.environ.get("HG_DB") or DEFAULT_DB
    host = args.host or os.environ.get("HG_HOST", "0.0.0.0")
    port = args.port if args.port is not None else int(os.environ.get("HG_PORT", "8787"))
    admin_user = args.admin_user or os.environ.get("HG_ADMIN_USER") or "admin"
    password_hash = (
        args.admin_password_hash
        if args.admin_password_hash is not None
        else os.environ.get("HG_ADMIN_PASSWORD_HASH", "")
    )
    if not password_hash:
        plain = os.environ.get("HG_ADMIN_PASSWORD", "")
        if plain:
            if len(plain) < 8:
                log.error("HG_ADMIN_PASSWORD 至少需要 8 位")
                sys.exit(2)
            password_hash = hash_password(plain)
            log.warning("正在使用明文环境变量 HG_ADMIN_PASSWORD；建议改用 HG_ADMIN_PASSWORD_HASH（python app.py hash-password 生成）")
    if password_hash and not is_valid_password_hash(password_hash):
        log.error("HG_ADMIN_PASSWORD_HASH 格式无效")
        sys.exit(2)
    session_ttl = (
        args.session_ttl
        if args.session_ttl is not None
        else int(os.environ.get("HG_SESSION_TTL", str(DEFAULT_SESSION_TTL)))
    )
    rate_limit = args.rate_limit if args.rate_limit is not None else int(os.environ.get("HG_RATE_LIMIT", "30"))
    rate_window = args.rate_window if args.rate_window is not None else int(os.environ.get("HG_RATE_WINDOW", "60"))
    trust_proxy = args.trust_proxy or env_bool("HG_TRUST_PROXY")
    httpd = make_server(
        host, port, db, admin_user, password_hash,
        rate_limit, rate_window, trust_proxy, session_ttl, 5, 300,
    )
    log.info(
        "listening on http://%s:%d db=%s admin=%s",
        host, httpd.server_address[1], os.path.abspath(db),
        ("on (user=%s)" % admin_user) if password_hash else "off (设置 HG_ADMIN_USER / HG_ADMIN_PASSWORD_HASH 后启用)",
    )
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


def resolve_db(args):
    return args.db or os.environ.get("HG_DB") or DEFAULT_DB


def cmd_add(args):
    devices = parse_devices(args.device) or None
    count = len(devices) if devices else max(1, args.count)
    codes = add_codes(resolve_db(args), count, args.note, args.project or DEFAULT_PROJECT, devices)
    for i, c in enumerate(codes):
        if devices:
            print("%s  ->  %s" % (c, devices[i]))
        else:
            print(c)


def cmd_list(args):
    for code, project, note, created_at, used_at, device_id, _token in list_codes(
            resolve_db(args), 1000, args.project or None):
        if used_at:
            print("%s  USED    %s  project=%s  device=%s  note=%s" % (
                code, fmt_time(used_at), project, device_id or "-", note or ""))
        elif device_id:
            print("%s  UNUSED  BOUND   project=%s  device=%s  note=%s" % (
                code, project, device_id, note or ""))
        else:
            print("%s  UNUSED  project=%s  note=%s" % (code, project, note or ""))


def cmd_stats(args):
    total, used, unused = stats(resolve_db(args), args.project or None)
    print("total=%d used=%d unused=%d" % (total, used, unused))


def cmd_projects(args):
    db = resolve_db(args)
    for slug, name, prefix, _salt, enabled, _created in list_projects(db):
        total, used, unused = stats(db, slug)
        print("%s  %s  prefix=%s  %s  total=%d used=%d unused=%d" % (
            slug, name, prefix, "enabled" if enabled else "disabled", total, used, unused))


def cmd_hash_password(_args):
    if sys.stdin.isatty():
        p1 = getpass.getpass("管理员密码（至少 8 位）: ")
        p2 = getpass.getpass("再次输入密码: ")
        if p1 != p2:
            sys.exit("两次输入不一致")
    else:
        p1 = sys.stdin.readline().rstrip("\r\n")
    if len(p1) < 8:
        sys.exit("密码至少需要 8 位")
    if len(p1) > 1024:
        sys.exit("密码过长")
    print("HG_ADMIN_PASSWORD_HASH=" + hash_password(p1))


def build_parser():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--db", default=None, help="SQLite 数据库路径（默认 HG_DB 或 data/codes.db）")

    p = argparse.ArgumentParser(description="红果激活码后台服务（单文件零依赖）", parents=[common])
    sub = p.add_subparsers(dest="cmd")

    ps = sub.add_parser("serve", parents=[common], help="启动 HTTP 服务")
    ps.add_argument("--host", default=None)
    ps.add_argument("--port", type=int, default=None)
    ps.add_argument("--admin-user", default=None, help="管理员用户名（默认 HG_ADMIN_USER 或 admin）")
    ps.add_argument("--admin-password-hash", default=None, help="管理员密码哈希（默认 HG_ADMIN_PASSWORD_HASH）")
    ps.add_argument("--session-ttl", type=int, default=None, help="管理会话有效秒数（默认 28800）")
    ps.add_argument("--rate-limit", type=int, default=None)
    ps.add_argument("--rate-window", type=int, default=None)
    ps.add_argument("--trust-proxy", action="store_true", default=False)
    ps.set_defaults(func=cmd_serve)

    pa = sub.add_parser("add", parents=[common], help="生成激活码")
    pa.add_argument("--count", type=int, default=1)
    pa.add_argument("--note", default="")
    pa.add_argument("--device", action="append", default=None,
                    help="绑定设备号（一机一码），可重复；给出时每个设备生成一个码且忽略 --count")
    pa.add_argument("--project", default=None, help="项目 slug（默认 HG_DEFAULT_PROJECT 或 hongguo）")
    pa.set_defaults(func=cmd_add)

    pl = sub.add_parser("list", parents=[common], help="列出激活码")
    pl.add_argument("--project", default=None, help="只列出该项目的激活码")
    pl.set_defaults(func=cmd_list)

    pt = sub.add_parser("stats", parents=[common], help="统计激活码")
    pt.add_argument("--project", default=None, help="只统计该项目的激活码")
    pt.set_defaults(func=cmd_stats)

    pp = sub.add_parser("projects", parents=[common], help="列出项目及各项目统计")
    pp.set_defaults(func=cmd_projects)

    ph = sub.add_parser("hash-password", help="生成管理员密码哈希")
    ph.set_defaults(func=cmd_hash_password)
    return p


def main(argv=None):
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        argv = ["serve"]
    args = build_parser().parse_args(argv)
    if getattr(args, "func", None) is None:
        args = build_parser().parse_args(argv + ["serve"])
    args.func(args)


if __name__ == "__main__":
    main()
