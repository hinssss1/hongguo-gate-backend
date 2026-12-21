#!/usr/bin/env python3
"""红果激活码后台服务（单文件，Python 3.8+ 标准库 + SQLite，零第三方依赖）

用法：
  python app.py serve --host 0.0.0.0 --port 8787 --db data/codes.db
  python app.py add --count 5 --note "第一批"
  python app.py list
  python app.py stats
  python app.py                        # 无子命令时等价于 serve

环境变量（均可选，命令行参数优先）：
  HG_HOST / HG_PORT / HG_DB / HG_ADMIN_TOKEN
  HG_RATE_LIMIT / HG_RATE_WINDOW / HG_TRUST_PROXY
"""
import argparse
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

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB = os.path.join(BASE_DIR, "data", "codes.db")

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


def norm_device(value):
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
        dev = norm_device(item)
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
            bind = norm_device(devices[i]) if devices and i < len(devices) else ""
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
    device_id = norm_device(device_id)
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
    device_id = norm_device(device_id)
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


# ---------------------------------------------------------------- 限流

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


# ---------------------------------------------------------------- HTTP

def fmt_time(ts):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)) if ts else "-"


class Handler(BaseHTTPRequestHandler):
    server_version = "HGGate/1.1"
    db_path = DEFAULT_DB
    admin_token = ""
    limiter = RateLimiter()
    trust_proxy = False

    # ---------- helpers

    def client_ip(self):
        if self.trust_proxy:
            xff = self.headers.get("X-Forwarded-For", "")
            if xff:
                return xff.split(",")[0].strip()
        return self.client_address[0]

    def send_json(self, status, obj):
        data = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def send_html(self, status, text):
        data = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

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

    def admin_authorized(self, supplied):
        if not self.admin_token:
            return False
        return hmac.compare_digest(str(supplied or ""), self.admin_token)

    # ---------- GET

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/healthz":
            self.send_json(200, {"ok": True, "service": "hongguo-gate", "time": int(time.time())})
            return
        if path == "/admin":
            if not self.admin_token:
                self.send_html(404, "<h3>404</h3>")
                return
            qs = parse_qs(parsed.query)
            if not self.admin_authorized(qs.get("token", [""])[0]):
                self.send_html(403, self._page("访问被拒绝", "<p>管理令牌不正确。</p>"))
                return
            self.send_html(200, self._admin_page(self.admin_token))
            return
        self.send_json(404, {"ok": False, "message": "not found"})

    # ---------- POST

    def do_POST(self):
        path = urlparse(self.path).path
        if path == "/api/activate":
            self._handle_activate()
        elif path == "/admin/add":
            self._handle_admin_add()
        else:
            self.send_json(404, {"ok": False, "message": "not found"})

    def _handle_activate(self):
        ip = self.client_ip()
        if not self.limiter.allow(ip):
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
        if not CODE_RE.match(code):
            self._log_attempt(ip, code, "bad_format")
            self.send_json(200, {"ok": False, "message": "激活码格式不正确"})
            return
        ok, message, token = redeem(self.db_path, code, device_id)
        self._log_attempt(ip, code, "ok" if ok else message)
        if ok:
            self.send_json(200, {"ok": True, "message": message, "token": token})
        else:
            self.send_json(200, {"ok": False, "message": message})

    def _handle_admin_add(self):
        raw = self.read_body(8192)
        if raw is None:
            self.send_html(400, self._page("请求错误", "<p>请求体为空或过大。</p>"))
            return
        ctype = (self.headers.get("Content-Type") or "").lower()
        devices = []
        if "application/json" in ctype:
            try:
                data = json.loads(raw)
                if not isinstance(data, dict):
                    raise ValueError
                token = data.get("token", "")
                note = str(data.get("note", ""))
                devices = parse_devices(data.get("devices") or data.get("device"))
                count = len(devices) if devices else int(data.get("count", 1))
            except Exception:
                self.send_html(400, self._page("请求错误", "<p>JSON 格式不正确。</p>"))
                return
        else:
            form = parse_qs(raw, keep_blank_values=True)
            token = form.get("token", [""])[0]
            note = form.get("note", [""])[0]
            devices = parse_devices(form.get("devices", []))
            if devices:
                count = len(devices)
            else:
                try:
                    count = int(form.get("count", ["1"])[0])
                except ValueError:
                    count = 1
        token = token or self.headers.get("X-Admin-Token", "")
        if not self.admin_authorized(token):
            self.send_html(403, self._page("访问被拒绝", "<p>管理令牌不正确。</p>"))
            return
        if count < 1 or count > 500:
            self.send_html(400, self._page("参数错误", "<p>单次数量限制 1~500。</p>"))
            return
        codes = add_codes(self.db_path, count, note.strip()[:120], DEFAULT_PROJECT, devices or None)
        log.info("admin added %d codes bound=%d", len(codes), len(devices))
        if devices:
            block = html.escape("\n".join("%s  ->  %s" % (c, d) for c, d in zip(codes, devices)))
            tail = "<p>一机一码：每个激活码只绑定上面那台设备，其它设备激活会提示「该激活码与当前设备不匹配」；用过一次即失效。</p>"
        else:
            block = html.escape("\n".join(codes))
            tail = "<p>每个激活码只能成功使用一次，请妥善保存。</p>"
        body = (
            "<h3>已生成 %d 个激活码</h3>"
            "<pre id=\"codes\" style=\"background:#f4f4f4;padding:12px;border-radius:6px;font-size:16px\">%s</pre>"
            "%s"
            "<p><a href=\"/admin?token=%s\">返回管理页</a></p>"
        ) % (len(codes), block, tail, html.escape(token, quote=True))
        self.send_html(200, self._page("生成成功", body))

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
            "button{padding:7px 14px;border:0;border-radius:4px;background:#d93a2b;color:#fff;cursor:pointer}"
            "table{border-collapse:collapse;width:100%%;font-size:14px}td,th{border:1px solid #e3e3e3;padding:6px;text-align:left}"
            "th{background:#fafafa}code{font-size:14px}</style></head><body>"
            "<h2>红果激活码后台</h2>%s</body></html>"
        ) % (html.escape(title), body)

    def _admin_page(self, token):
        total, used, unused = stats(self.db_path)
        rows = list_codes(self.db_path, 300)
        trs = []
        for code, _project, note, created_at, used_at, device_id, _token in rows:
            state = "<b style=\"color:#c62828\">已使用</b>" if used_at else "<b style=\"color:#2e7d32\">未使用</b>"
            dev = html.escape(device_id or "")
            if dev and not used_at:
                dev += " <span style=\"color:#888\">（已绑定）</span>"
            trs.append(
                "<tr><td><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
                % (
                    html.escape(code), state, html.escape(note or ""),
                    html.escape(fmt_time(used_at)), dev,
                    html.escape(fmt_time(created_at)),
                )
            )
        token_attr = html.escape(token, quote=True)
        body = (
            "<p>总数 <b>%d</b> ｜ 已使用 <b>%d</b> ｜ 未使用 <b>%d</b></p>"
            "<form method=\"post\" action=\"/admin/add\">"
            "<input type=\"hidden\" name=\"token\" value=\"%s\">"
            "数量 <input type=\"number\" name=\"count\" value=\"5\" min=\"1\" max=\"500\" style=\"width:90px\">"
            "备注 <input type=\"text\" name=\"note\" placeholder=\"批次说明\" maxlength=\"120\">"
            "<div>绑定设备号（选填，每行一个；填了就按设备号一机一码，数量自动取行数）<br>"
            "<textarea name=\"devices\" rows=\"2\" style=\"width:100%%;max-width:640px;padding:6px;border:1px solid #bbb;border-radius:4px\"></textarea></div>"
            "<button type=\"submit\">生成激活码</button></form>"
            "<h3>最近 300 个激活码</h3>"
            "<table><tr><th>激活码</th><th>状态</th><th>备注</th><th>使用时间</th><th>绑定/使用设备</th><th>创建时间</th></tr>%s</table>"
            "<p style=\"color:#888;font-size:12px\">提示：请勿在公开网络使用 HTTP 访问此页面，生产环境请启用 HTTPS。</p>"
        ) % (total, used, unused, token_attr, "".join(trs))
        return self._page("激活码管理", body)


# ---------------------------------------------------------------- 服务与 CLI

def make_server(host, port, db_path, admin_token="", rate_limit=30, rate_window=60, trust_proxy=False):
    init_db(db_path)
    Handler.db_path = db_path
    Handler.admin_token = admin_token or ""
    Handler.limiter = RateLimiter(rate_limit, rate_window)
    Handler.trust_proxy = bool(trust_proxy)
    return ThreadingHTTPServer((host, port), Handler)


def env_bool(name):
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


def cmd_serve(args):
    db = args.db or os.environ.get("HG_DB") or DEFAULT_DB
    host = args.host or os.environ.get("HG_HOST", "0.0.0.0")
    port = args.port if args.port is not None else int(os.environ.get("HG_PORT", "8787"))
    admin_token = args.admin_token if args.admin_token is not None else os.environ.get("HG_ADMIN_TOKEN", "")
    rate_limit = args.rate_limit if args.rate_limit is not None else int(os.environ.get("HG_RATE_LIMIT", "30"))
    rate_window = args.rate_window if args.rate_window is not None else int(os.environ.get("HG_RATE_WINDOW", "60"))
    trust_proxy = args.trust_proxy or env_bool("HG_TRUST_PROXY")
    httpd = make_server(host, port, db, admin_token, rate_limit, rate_window, trust_proxy)
    log.info("listening on http://%s:%d db=%s admin=%s",
             host, httpd.server_address[1], os.path.abspath(db), "on" if admin_token else "off")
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


def build_parser():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--db", default=None, help="SQLite 数据库路径（默认 HG_DB 或 data/codes.db）")

    p = argparse.ArgumentParser(description="红果激活码后台服务（单文件零依赖）", parents=[common])
    sub = p.add_subparsers(dest="cmd")

    ps = sub.add_parser("serve", parents=[common], help="启动 HTTP 服务")
    ps.add_argument("--host", default=None)
    ps.add_argument("--port", type=int, default=None)
    ps.add_argument("--admin-token", default=None, help="管理页/发码接口令牌，留空则关闭管理页")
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
