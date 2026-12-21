"""PostgreSQL storage for hongguo-gate on Moonbase managed database.

Moonbase injects DATABASE_URL + PILOT_DB_CA_FILE + PILOT_DB_SERVER_NAME.
TLS is verified against the CA file; the certificate name may differ from
the host in DATABASE_URL, so connect to the resolved address (hostaddr)
while verifying against PILOT_DB_SERVER_NAME (host).
Same interface as gate.py's SQLite functions.

DDL / DML split (important):
- The runtime DB user has no CREATE privilege, so app startup must NEVER
  run CREATE. Only migrate.py (declared in moonbase.json, runs on deploy,
  possibly with a more privileged user) creates the table via init_db().
- migrate prefers `public.codes` (if the migrate user can CREATE there)
  and grants SELECT/INSERT/UPDATE/DELETE to PUBLIC, so the separate
  runtime user can do DML regardless of who owns the table. If public is
  not writable it falls back to its own `hongguo_gate` schema, again with
  USAGE + DML grants to PUBLIC.
- Runtime code below is DML only (SELECT/INSERT/UPDATE), uses the
  unqualified table name with search_path=public,hongguo_gate so it finds
  the table wherever migrate put it, and raises TableMissing (instead of
  crashing) if migrate has not created it yet.
"""
import hmac
import os
import secrets
import socket
import time
from urllib.parse import urlparse, unquote

import psycopg

import gate

# public first: migrate creates there when privileged. A nonexistent
# hongguo_gate schema in search_path is silently ignored by PostgreSQL.
SEARCH_PATH = "public,hongguo_gate"
_OPTIONS = "-c search_path=" + SEARCH_PATH

_TABLE_DDL = """
CREATE TABLE IF NOT EXISTS {qualified} (
    code TEXT PRIMARY KEY,
    project TEXT NOT NULL DEFAULT 'hongguo',
    note TEXT NOT NULL DEFAULT '',
    created_at BIGINT NOT NULL,
    used_at BIGINT,
    device_id TEXT,
    token TEXT
)
"""

_PROJECTS_DDL = """
CREATE TABLE IF NOT EXISTS {qualified} (
    slug TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    prefix TEXT NOT NULL,
    salt TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at BIGINT NOT NULL
)
"""

# Admin sessions live in Postgres too: in-process memory loses them on
# restart and does not share them between gunicorn workers, which showed
# up as "refresh logs me out". Only the SHA-256 of the cookie is stored.
_SESSIONS_DDL = """
CREATE TABLE IF NOT EXISTS {qualified} (
    session_hash TEXT PRIMARY KEY,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL
)
"""


class DatabaseUnavailable(RuntimeError):
    """DB unreachable / not ready; callers should answer 503, not crash."""


class TableMissing(DatabaseUnavailable):
    """codes table does not exist yet (migrate has not run / failed)."""


def _connect():
    url = os.environ["DATABASE_URL"]
    ca = os.environ.get("PILOT_DB_CA_FILE", "")
    server_name = os.environ.get("PILOT_DB_SERVER_NAME", "")
    if not ca or not os.path.exists(ca):
        return psycopg.connect(url, connect_timeout=15, options=_OPTIONS)
    u = urlparse(url)
    kwargs = dict(
        dbname=(u.path or "/").lstrip("/"),
        user=unquote(u.username or ""),
        password=unquote(u.password or ""),
        port=u.port or 5432,
        sslmode="verify-full",
        sslrootcert=ca,
        connect_timeout=15,
        options=_OPTIONS,
    )
    if server_name and u.hostname and server_name != u.hostname:
        # TCP to the real host, TLS identity = certificate server name.
        infos = socket.getaddrinfo(u.hostname, kwargs["port"], proto=socket.IPPROTO_TCP)
        kwargs["hostaddr"] = infos[0][4][0]
        kwargs["host"] = server_name
    else:
        kwargs["host"] = u.hostname
    return psycopg.connect(**kwargs)


def _wrap(fn):
    """Translate psycopg errors into DatabaseUnavailable/TableMissing."""
    try:
        return fn()
    except psycopg.errors.UndefinedTable as e:
        raise TableMissing("codes table missing; run migrate (python migrate.py)") from e
    except psycopg.Error as e:
        raise DatabaseUnavailable(str(e)) from e


# ---------------------------------------------------------------- migrate
# init_db() is DDL and must ONLY be called from migrate.py, never at app
# startup (runtime user has no CREATE privilege).

def _try(con, sql):
    """Best-effort statement inside a savepoint; ignore privilege errors."""
    try:
        with con.transaction():
            con.execute(sql)
        return True
    except psycopg.Error:
        return False


def _finish_table(con, qualified, schema, index_sql=None):
    """Index + DML grants for the runtime user. Best-effort: the table may
    be owned by the migrate user while the app runs as someone else, so
    grant to PUBLIC; failures here must not fail the whole migrate."""
    if schema != "public":
        _try(con, "GRANT USAGE ON SCHEMA %s TO PUBLIC" % schema)
    if index_sql:
        _try(con, index_sql)
    _try(con, "GRANT SELECT, INSERT, UPDATE, DELETE ON %s TO PUBLIC" % qualified)


def _create_schema_if_missing(con, schema):
    # CREATE SCHEMA IF NOT EXISTS still requires CREATE on the database
    # even when the schema already exists, so check first.
    exists = con.execute("SELECT to_regnamespace(%s)", (schema,)).fetchone()[0]
    if not exists:
        con.execute("CREATE SCHEMA %s" % schema)


def _ensure_sessions(con, schema):
    """Create admin_sessions next to codes (migrate only). If CREATE is
    denied in that schema, fall back to our own hongguo_gate schema;
    runtime search_path=public,hongguo_gate finds it either way.
    Returns qualified name or None."""
    for sch in ([schema] if schema == "hongguo_gate" else [schema, "hongguo_gate"]):
        qualified = "%s.admin_sessions" % sch
        try:
            with con.transaction():  # savepoint
                if sch == "hongguo_gate":
                    _create_schema_if_missing(con, "hongguo_gate")
                con.execute(_SESSIONS_DDL.format(qualified=qualified))
        except psycopg.Error:
            continue
        _finish_table(con, qualified, sch,
                      "CREATE INDEX IF NOT EXISTS admin_sessions_expires_idx "
                      "ON %s(expires_at)" % qualified)
        return qualified
    return None


def _ensure_projects(con, schema):
    """Create projects table next to codes and seed default projects (migrate only)."""
    for sch in ([schema] if schema == "hongguo_gate" else [schema, "hongguo_gate"]):
        qualified = "%s.projects" % sch
        try:
            with con.transaction():  # savepoint
                if sch == "hongguo_gate":
                    _create_schema_if_missing(con, "hongguo_gate")
                con.execute(_PROJECTS_DDL.format(qualified=qualified))
        except psycopg.Error:
            continue
        _finish_table(con, qualified, sch)
        try:
            with con.transaction():
                for slug, name, prefix, salt in gate.PROJECT_SEEDS:
                    con.execute(
                        "INSERT INTO %s (slug, name, prefix, salt, enabled, created_at) "
                        "VALUES (%%s, %%s, %%s, %%s, 1, %%s) ON CONFLICT (slug) DO NOTHING" % qualified,
                        (slug, name, prefix, salt, int(time.time())))
        except psycopg.Error:
            pass
        return qualified
    return None


def init_db():
    """Create codes + admin_sessions + projects tables. migrate.py only.
    Returns (codes_qualified, sessions_qualified_or_None)."""
    with _connect() as con:
        pub = con.execute("SELECT to_regclass('public.codes')").fetchone()[0]
        own = con.execute("SELECT to_regclass('hongguo_gate.codes')").fetchone()[0]
        if pub:
            qualified, schema = "public.codes", "public"
        elif own:
            # Existing data in our schema: keep it, just fix grants/index.
            qualified, schema = "hongguo_gate.codes", "hongguo_gate"
        else:
            # Fresh install: prefer public (migrate may run privileged),
            # fall back to our own schema if CREATE on public is denied.
            try:
                with con.transaction():  # savepoint: failure rolls back
                    con.execute(_TABLE_DDL.format(qualified="public.codes"))
                qualified, schema = "public.codes", "public"
            except psycopg.Error:
                _create_schema_if_missing(con, "hongguo_gate")
                con.execute(_TABLE_DDL.format(qualified="hongguo_gate.codes"))
                qualified, schema = "hongguo_gate.codes", "hongguo_gate"
        _finish_table(con, qualified, schema,
                      "CREATE INDEX IF NOT EXISTS codes_created_idx "
                      "ON %s(created_at)" % qualified)
        # 老库升级：补 project 列（IF NOT EXISTS 幂等）
        _try(con, "ALTER TABLE %s ADD COLUMN IF NOT EXISTS project TEXT NOT NULL DEFAULT 'hongguo'" % qualified)
        _try(con, "CREATE INDEX IF NOT EXISTS codes_project_idx ON %s(project, used_at)" % qualified)
        _ensure_projects(con, schema)
        sessions = _ensure_sessions(con, schema)
        return qualified, sessions


# ---------------------------------------------------------------- 项目

def list_projects():
    def _do():
        with _connect() as con:
            return con.execute(
                "SELECT slug, name, prefix, salt, enabled, created_at FROM projects "
                "ORDER BY created_at, slug").fetchall()
    return _wrap(_do)


def get_project(slug):
    def _do():
        with _connect() as con:
            return con.execute(
                "SELECT slug, name, prefix, salt, enabled, created_at FROM projects "
                "WHERE slug = %s", (slug,)).fetchone()
    return _wrap(_do)


def create_project(slug, name, prefix, salt=None):
    def _do():
        salt_val = salt or secrets.token_hex(4).upper()
        with _connect() as con:
            con.execute(
                "INSERT INTO projects (slug, name, prefix, salt, enabled, created_at) "
                "VALUES (%s, %s, %s, %s, 1, %s)",
                (slug, name, prefix, salt_val, int(time.time())))
    return _wrap(_do)


def set_project_enabled(slug, enabled):
    def _do():
        with _connect() as con:
            cur = con.execute("UPDATE projects SET enabled = %s WHERE slug = %s",
                              (1 if enabled else 0, slug))
            return cur.rowcount >= 1
    return _wrap(_do)


# ---------------------------------------------------------------- 激活码

def add_codes(project, count, note="", devices=None):
    """devices 给出时：按下标为每个码绑定设备（一机一码，该码只能在这台设备上激活）。"""
    def _do():
        row = get_project(project)
        if row is None:
            raise ValueError("unknown project: %s" % project)
        prefix, salt = row[2], row[3]
        now = int(time.time())
        out = []
        with _connect() as con:
            for i in range(count):
                bind = gate.norm_device(devices[i]) if devices and i < len(devices) else ""
                for _try_i in range(30):
                    code = gate.gen_code(prefix, salt)
                    cur = con.execute(
                        "INSERT INTO codes (code, project, note, created_at, device_id) "
                        "VALUES (%s, %s, %s, %s, %s) ON CONFLICT (code) DO NOTHING",
                        (code, project, (note or "")[:120], now, bind or None),
                    )
                    if cur.rowcount == 1:
                        out.append(code)
                        break
                else:
                    raise RuntimeError("无法生成唯一激活码")
        return out
    return _wrap(_do)


def redeem(project, code, device_id):
    """One-time redemption; atomic UPDATE so concurrency can't double-spend.
    发码时绑定了设备的码（device_id 非空），只有该设备能激活。"""
    def _do():
        device_id_n = gate.norm_device(device_id)
        token = secrets.token_hex(16)
        now = int(time.time())
        with _connect() as con:
            cur = con.execute(
                "UPDATE codes SET used_at = %s, device_id = %s, token = %s "
                "WHERE code = %s AND project = %s AND used_at IS NULL "
                "AND (device_id IS NULL OR device_id = %s)",
                (now, device_id_n, token, code, project, device_id_n),
            )
            if cur.rowcount == 1:
                return True, "激活成功", token
            row = con.execute(
                "SELECT used_at FROM codes WHERE code = %s AND project = %s",
                (code, project)).fetchone()
            if row is None:
                return False, "激活码不存在", None
            if row[0] is not None:
                return False, "该激活码已被使用", None
            return False, "该激活码与当前设备不匹配", None
    return _wrap(_do)


def verify_code(project, code, device_id, token):
    """联网校验：激活码是否由这台设备激活、凭证是否一致。只读，不消耗码。"""
    def _do():
        device_id_n = gate.norm_device(device_id)
        token_n = token.strip() if isinstance(token, str) else ""
        with _connect() as con:
            row = con.execute(
                "SELECT used_at, device_id, token FROM codes WHERE code = %s AND project = %s",
                (code, project)).fetchone()
        if row is None:
            return False, "激活码不存在"
        used_at, db_dev, db_token = row[0], row[1], row[2]
        if used_at is None:
            return False, "该激活码尚未激活"
        if (db_dev or "") != device_id_n:
            return False, "该激活码已绑定其他设备"
        if not token_n or not db_token or not hmac.compare_digest(str(db_token), token_n):
            return False, "激活凭证无效"
        return True, "有效"
    return _wrap(_do)


def reset_code(project, code):
    """解绑：清空使用状态与设备绑定，让该码可以重新激活（换电脑用）。"""
    def _do():
        with _connect() as con:
            cur = con.execute(
                "UPDATE codes SET used_at = NULL, device_id = NULL, token = NULL "
                "WHERE code = %s AND project = %s", (code, project))
            return cur.rowcount >= 1
    return _wrap(_do)


def delete_code(project, code):
    """作废：删除激活码记录，之后激活与联网校验都会失败。"""
    def _do():
        with _connect() as con:
            cur = con.execute(
                "DELETE FROM codes WHERE code = %s AND project = %s", (code, project))
            return cur.rowcount >= 1
    return _wrap(_do)


def list_codes(project=None, limit=200):
    def _do():
        with _connect() as con:
            if project:
                return con.execute(
                    "SELECT code, project, note, created_at, used_at, device_id, token FROM codes "
                    "WHERE project = %s ORDER BY used_at IS NOT NULL, created_at DESC, code LIMIT %s",
                    (project, limit),
                ).fetchall()
            return con.execute(
                "SELECT code, project, note, created_at, used_at, device_id, token FROM codes "
                "ORDER BY used_at IS NOT NULL, created_at DESC, code LIMIT %s",
                (limit,),
            ).fetchall()
    return _wrap(_do)


def stats(project=None):
    def _do():
        with _connect() as con:
            if project:
                total = con.execute("SELECT COUNT(*) FROM codes WHERE project = %s",
                                    (project,)).fetchone()[0]
                used = con.execute(
                    "SELECT COUNT(*) FROM codes WHERE project = %s AND used_at IS NOT NULL",
                    (project,)).fetchone()[0]
            else:
                total = con.execute("SELECT COUNT(*) FROM codes").fetchone()[0]
                used = con.execute("SELECT COUNT(*) FROM codes WHERE used_at IS NOT NULL").fetchone()[0]
        return total, used, total - used
    return _wrap(_do)


# ---------------------------------------------------------------- sessions
# Runtime DML only. Table created by migrate (init_db above).

def create_session(session_hash, expires_at):
    def _do():
        now = int(time.time())
        with _connect() as con:
            con.execute("DELETE FROM admin_sessions WHERE expires_at < %s", (now,))
            con.execute(
                "INSERT INTO admin_sessions (session_hash, created_at, expires_at) "
                "VALUES (%s, %s, %s) ON CONFLICT (session_hash) "
                "DO UPDATE SET expires_at = EXCLUDED.expires_at",
                (session_hash, now, int(expires_at)),
            )
    return _wrap(_do)


def session_expiry(session_hash):
    """Expiry epoch for a session hash, or None if unknown/expired."""
    def _do():
        with _connect() as con:
            row = con.execute(
                "SELECT expires_at FROM admin_sessions WHERE session_hash = %s",
                (session_hash,),
            ).fetchone()
            if row is None:
                return None
            if row[0] < time.time():
                con.execute("DELETE FROM admin_sessions WHERE session_hash = %s",
                            (session_hash,))
                return None
            return row[0]
    return _wrap(_do)


def delete_session(session_hash):
    def _do():
        with _connect() as con:
            con.execute("DELETE FROM admin_sessions WHERE session_hash = %s",
                        (session_hash,))
    return _wrap(_do)
