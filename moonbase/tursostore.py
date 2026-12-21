"""Turso (libSQL) storage for hongguo-gate via HTTP pipeline API.

Stdlib only (urllib). Env: TURSO_DATABASE_URL (libsql://... or https://...)
and TURSO_AUTH_TOKEN. Same interface/semantics as pgstore.py.
Unlike Moonbase Postgres, Turso allows DDL from the app, so init_db()
(CREATE TABLE IF NOT EXISTS) may run at startup.
"""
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
         "code TEXT PRIMARY KEY, note TEXT NOT NULL DEFAULT '', "
         "created_at INTEGER NOT NULL, used_at INTEGER, "
         "device_id TEXT, token TEXT)", []),
        ("CREATE TABLE IF NOT EXISTS admin_sessions ("
         "session_hash TEXT PRIMARY KEY, created_at INTEGER NOT NULL, "
         "expires_at INTEGER NOT NULL)", []),
        ("CREATE INDEX IF NOT EXISTS codes_created_idx ON codes(created_at)", []),
        ("CREATE INDEX IF NOT EXISTS admin_sessions_expires_idx "
         "ON admin_sessions(expires_at)", []),
    ])
    return "codes", "admin_sessions"


def add_codes(count, note=""):
    now = int(time.time())
    out = []
    for _ in range(count):
        for _try in range(30):
            code = gate.gen_code()
            _, affected = _exec(
                "INSERT INTO codes (code, note, created_at) VALUES (?, ?, ?) "
                "ON CONFLICT (code) DO NOTHING",
                (code, (note or "")[:120], now))
            if affected == 1:
                out.append(code)
                break
        else:
            raise RuntimeError("无法生成唯一激活码")
    return out


def redeem(code, device_id):
    token = secrets.token_hex(16)
    now = int(time.time())
    _, affected = _exec(
        "UPDATE codes SET used_at = ?, device_id = ?, token = ? "
        "WHERE code = ? AND used_at IS NULL",
        (now, device_id, token, code))
    if affected == 1:
        return True, "激活成功", token
    rows, _ = _exec("SELECT used_at FROM codes WHERE code = ?", (code,))
    if not rows:
        return False, "激活码不存在", None
    return False, "该激活码已被使用", None


def list_codes(limit=200):
    rows, _ = _exec(
        "SELECT code, note, created_at, used_at, device_id, token FROM codes "
        "ORDER BY used_at IS NOT NULL, created_at DESC, code LIMIT ?",
        (int(limit),))
    return rows


def stats():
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
