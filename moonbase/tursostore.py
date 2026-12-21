"""Turso (libSQL) storage for hongguo-gate via HTTP pipeline API.

Stdlib only (urllib). Env: TURSO_DATABASE_URL (libsql://... or https://...)
and TURSO_AUTH_TOKEN. Same interface/semantics as pgstore.py.
Unlike Moonbase Postgres, Turso allows DDL from the app, so init_db()
(CREATE TABLE IF NOT EXISTS) may run at startup.
"""
import hmac
import json
import os
import secrets
import time
import urllib.error
import urllib.request

import gate


class DatabaseUnavailable(RuntimeError):
    """DB unreachable / error; callers should answer 503, not crash."""


class TableMissing(DatabaseUnavailable):
    pass


def _base_url():
    url = os.environ.get("TURSO_DATABASE_URL", "").strip()
    if url.startswith("libsql://"):
        url = "https://" + url[len("libsql://"):]
    return url.rstrip("/")


def _arg(v):
    if v is None:
        return {"type": "null"}
    if isinstance(v, bool):
        return {"type": "integer", "value": str(int(v))}
    if isinstance(v, int):
        return {"type": "integer", "value": str(v)}
    if isinstance(v, float):
        return {"type": "float", "value": v}
    return {"type": "text", "value": str(v)}


def _val(cell):
    t = cell.get("type")
    if t == "null":
        return None
    if t == "integer":
        return int(cell["value"])
    if t == "float":
        return float(cell["value"])
    return cell.get("value")


def _pipeline(stmts):
    """stmts: list of (sql, args). Returns list of (rows, affected_row_count)."""
    base = _base_url()
    token = os.environ.get("TURSO_AUTH_TOKEN", "")
    if not base or not token:
        raise DatabaseUnavailable("TURSO_DATABASE_URL/TURSO_AUTH_TOKEN not set")
    requests = [
        {"type": "execute",
         "stmt": {"sql": sql, "args": [_arg(a) for a in args]}}
        for sql, args in stmts
    ] + [{"type": "close"}]
    req = urllib.request.Request(
        base + "/v2/pipeline",
        data=json.dumps({"requests": requests}).encode(),
        headers={"Authorization": "Bearer " + token,
                 "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            payload = json.loads(resp.read().decode())
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise DatabaseUnavailable(str(e)) from e
    out = []
    for item in payload.get("results", [])[:len(stmts)]:
        if item.get("type") == "error":
            msg = str((item.get("error") or {}).get("message", item))
            if "no such table" in msg:
                raise TableMissing(msg)
            raise DatabaseUnavailable(msg)
        result = (item.get("response") or {}).get("result") or {}
        rows = [tuple(_val(c) for c in row) for row in result.get("rows", [])]
        out.append((rows, result.get("affected_row_count", 0)))
    if len(out) != len(stmts):
        raise DatabaseUnavailable("unexpected Turso response: %r" % (payload,))
    return out


def _exec(sql, args=()):
    return _pipeline([(sql, list(args))])[0]


def init_db():
    _pipeline([
        ("CREATE TABLE IF NOT EXISTS codes ("
         "code TEXT PRIMARY KEY, project TEXT NOT NULL DEFAULT 'hongguo', "
         "note TEXT NOT NULL DEFAULT '', "
         "created_at INTEGER NOT NULL, used_at INTEGER, "
         "device_id TEXT, token TEXT)", []),
        ("CREATE TABLE IF NOT EXISTS admin_sessions ("
         "session_hash TEXT PRIMARY KEY, created_at INTEGER NOT NULL, "
         "expires_at INTEGER NOT NULL)", []),
        ("CREATE TABLE IF NOT EXISTS projects ("
         "slug TEXT PRIMARY KEY, name TEXT NOT NULL, prefix TEXT NOT NULL, "
         "salt TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, "
         "created_at INTEGER NOT NULL)", []),
        ("CREATE INDEX IF NOT EXISTS codes_created_idx ON codes(created_at)", []),
        ("CREATE INDEX IF NOT EXISTS admin_sessions_expires_idx "
         "ON admin_sessions(expires_at)", []),
    ])
    # 老库升级：已有 codes 表若没有 project 列就补上（重复列错误忽略）
    try:
        _exec("ALTER TABLE codes ADD COLUMN project TEXT NOT NULL DEFAULT 'hongguo'")
    except DatabaseUnavailable as e:
        if "duplicate column" not in str(e).lower():
            raise
    _exec("CREATE INDEX IF NOT EXISTS codes_project_idx ON codes(project, used_at)")
    now = int(time.time())
    for slug, name, prefix, salt in gate.PROJECT_SEEDS:
        _exec("INSERT INTO projects (slug, name, prefix, salt, enabled, created_at) "
              "VALUES (?, ?, ?, ?, 1, ?) ON CONFLICT (slug) DO NOTHING",
              (slug, name, prefix, salt, now))
    return "codes", "admin_sessions", "projects"


# ---------------------------------------------------------------- 项目

def list_projects():
    rows, _ = _exec(
        "SELECT slug, name, prefix, salt, enabled, created_at FROM projects "
        "ORDER BY created_at, slug")
    return rows


def get_project(slug):
    rows, _ = _exec(
        "SELECT slug, name, prefix, salt, enabled, created_at FROM projects WHERE slug = ?",
        (slug,))
    return rows[0] if rows else None


def create_project(slug, name, prefix, salt=None):
    salt = salt or secrets.token_hex(4).upper()
    try:
        _exec("INSERT INTO projects (slug, name, prefix, salt, enabled, created_at) "
              "VALUES (?, ?, ?, ?, 1, ?)",
              (slug, name, prefix, salt, int(time.time())))
    except DatabaseUnavailable as e:
        if "unique" in str(e).lower():
            raise ValueError("project already exists: %s" % slug) from e
        raise


def set_project_enabled(slug, enabled):
    _, affected = _exec("UPDATE projects SET enabled = ? WHERE slug = ?",
                        (1 if enabled else 0, slug))
    return affected >= 1


# ---------------------------------------------------------------- 激活码

def add_codes(project, count, note="", devices=None):
    """devices 给出时：按下标为每个码绑定设备（一机一码，该码只能在这台设备上激活）。"""
    row = get_project(project)
    if row is None:
        raise ValueError("unknown project: %s" % project)
    prefix, salt = row[2], row[3]
    now = int(time.time())
    out = []
    for i in range(count):
        bind = gate.norm_device(devices[i]) if devices and i < len(devices) else ""
        for _try in range(30):
            code = gate.gen_code(prefix, salt)
            _, affected = _exec(
                "INSERT INTO codes (code, project, note, created_at, device_id) "
                "VALUES (?, ?, ?, ?, ?) ON CONFLICT (code) DO NOTHING",
                (code, project, (note or "")[:120], now, bind or None))
            if affected == 1:
                out.append(code)
                break
        else:
            raise RuntimeError("无法生成唯一激活码")
    return out


def redeem(project, code, device_id):
    device_id = gate.norm_device(device_id)
    token = os.urandom(16).hex()
    now = int(time.time())
    _, affected = _exec(
        "UPDATE codes SET used_at = ?, device_id = ?, token = ? "
        "WHERE code = ? AND project = ? AND used_at IS NULL "
        "AND (device_id IS NULL OR device_id = ?)",
        (now, device_id, token, code, project, device_id))
    if affected == 1:
        return True, "激活成功", token
    rows, _ = _exec(
        "SELECT used_at, device_id FROM codes WHERE code = ? AND project = ?", (code, project))
    if not rows:
        return False, "激活码不存在", None
    if rows[0][0] is not None:
        return False, "该激活码已被使用", None
    return False, "该激活码与当前设备不匹配", None


def verify_code(project, code, device_id, token):
    """联网校验：激活码是否由这台设备激活、凭证是否一致。只读，不消耗码。"""
    device_id = gate.norm_device(device_id)
    token = token.strip() if isinstance(token, str) else ""
    rows, _ = _exec(
        "SELECT used_at, device_id, token FROM codes WHERE code = ? AND project = ?",
        (code, project))
    if not rows:
        return False, "激活码不存在"
    used_at, db_dev, db_token = rows[0]
    if used_at is None:
        return False, "该激活码尚未激活"
    if (db_dev or "") != device_id:
        return False, "该激活码已绑定其他设备"
    if not token or not db_token or not hmac.compare_digest(str(db_token), token):
        return False, "激活凭证无效"
    return True, "有效"


def reset_code(project, code):
    """解绑：清空使用状态与设备绑定，让该码可以重新激活（换电脑用）。"""
    _, affected = _exec(
        "UPDATE codes SET used_at = NULL, device_id = NULL, token = NULL "
        "WHERE code = ? AND project = ?", (code, project))
    return affected >= 1


def delete_code(project, code):
    """作废：删除激活码记录，之后激活与联网校验都会失败。"""
    _, affected = _exec("DELETE FROM codes WHERE code = ? AND project = ?", (code, project))
    return affected >= 1


def list_codes(project=None, limit=200):
    if project:
        rows, _ = _exec(
            "SELECT code, project, note, created_at, used_at, device_id, token FROM codes "
            "WHERE project = ? "
            "ORDER BY used_at IS NOT NULL, created_at DESC, code LIMIT ?",
            (project, int(limit)))
    else:
        rows, _ = _exec(
            "SELECT code, project, note, created_at, used_at, device_id, token FROM codes "
            "ORDER BY used_at IS NOT NULL, created_at DESC, code LIMIT ?",
            (int(limit),))
    return rows


def stats(project=None):
    if project:
        (total_rows, _), (used_rows, _) = _pipeline([
            ("SELECT COUNT(*) FROM codes WHERE project = ?", [project]),
            ("SELECT COUNT(*) FROM codes WHERE project = ? AND used_at IS NOT NULL", [project]),
        ])
    else:
        (total_rows, _), (used_rows, _) = _pipeline([
            ("SELECT COUNT(*) FROM codes", []),
            ("SELECT COUNT(*) FROM codes WHERE used_at IS NOT NULL", []),
        ])
    total, used = total_rows[0][0], used_rows[0][0]
    return total, used, total - used


def create_session(session_hash, expires_at):
    now = int(time.time())
    _pipeline([
        ("DELETE FROM admin_sessions WHERE expires_at < ?", [now]),
        ("INSERT INTO admin_sessions (session_hash, created_at, expires_at) "
         "VALUES (?, ?, ?) ON CONFLICT (session_hash) "
         "DO UPDATE SET expires_at = excluded.expires_at",
         [session_hash, now, int(expires_at)]),
    ])


def session_expiry(session_hash):
    rows, _ = _exec(
        "SELECT expires_at FROM admin_sessions WHERE session_hash = ?",
        (session_hash,))
    if not rows:
        return None
    if rows[0][0] < time.time():
        delete_session(session_hash)
        return None
    return rows[0][0]


def delete_session(session_hash):
    _exec("DELETE FROM admin_sessions WHERE session_hash = ?", (session_hash,))
