"""Local test: mock Turso pipeline API backed by sqlite3. No network/secrets."""
import json, os, sqlite3, threading, time
from http.server import BaseHTTPRequestHandler, HTTPServer

DB = sqlite3.connect(":memory:", check_same_thread=False)
LOCK = threading.Lock()

def cell(v):
    if v is None: return {"type": "null"}
    if isinstance(v, int): return {"type": "integer", "value": str(v)}
    return {"type": "text", "value": str(v)}

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        assert self.path == "/v2/pipeline"
        assert self.headers.get("Authorization") == "Bearer test-token"
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        results = []
        with LOCK:
            for r in body["requests"]:
                if r["type"] == "close":
                    results.append({"type": "ok", "response": {"type": "close"}})
                    continue
                sql = r["stmt"]["sql"]
                args = [None if a["type"] == "null" else
                        int(a["value"]) if a["type"] == "integer" else a["value"]
                        for a in r["stmt"].get("args", [])]
                try:
                    cur = DB.execute(sql, args)
                    rows = [[cell(v) for v in row] for row in cur.fetchall()]
                    DB.commit()
                    results.append({"type": "ok", "response": {"type": "execute",
                        "result": {"cols": [], "rows": rows,
                                   "affected_row_count": cur.rowcount if cur.rowcount > 0 else 0,
                                   "last_insert_rowid": None}}})
                except sqlite3.Error as e:
                    results.append({"type": "error",
                                    "error": {"message": str(e), "code": "SQLITE_ERROR"}})
        data = json.dumps({"baton": None, "base_url": None, "results": results}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

srv = HTTPServer(("127.0.0.1", 0), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
os.environ["TURSO_DATABASE_URL"] = "libsql://127.0.0.1:%d" % srv.server_address[1]
# libsql:// would become https://; point at mock http instead, keep token check
os.environ["TURSO_DATABASE_URL"] = "http://127.0.0.1:%d" % srv.server_address[1]
os.environ["TURSO_AUTH_TOKEN"] = "test-token"

import tursostore as t

t.init_db(); t.init_db()  # idempotent
projs = dict((p[0], p) for p in t.list_projects())
assert "hongguo" in projs and "meiyou" in projs, projs
assert projs["hongguo"][2] == "HG" and projs["meiyou"][2] == "MY", projs

codes = t.add_codes("hongguo", 3, "批次1")
assert len(codes) == 3 and len(set(codes)) == 3, codes
assert all(c.startswith("HG-") for c in codes), codes
assert t.stats() == (3, 0, 3), t.stats()
assert t.stats("hongguo") == (3, 0, 3)
assert t.stats("meiyou") == (0, 0, 0)
ok, msg, token = t.redeem("hongguo", codes[0], "device-1")
assert ok and msg == "激活成功" and token, (ok, msg, token)
ok, msg, token = t.redeem("hongguo", codes[0], "device-2")
assert not ok and msg == "该激活码已被使用" and token is None
ok, msg, token = t.redeem("hongguo", "HG-XXXX-XXXX", "d")
assert not ok and msg == "激活码不存在"
assert t.stats() == (3, 1, 2)
rows = t.list_codes("hongguo", 10)
assert len(rows) == 3 and rows[-1][0] == codes[0] and rows[-1][5] == "device-1", rows

# 多项目隔离
cmy = t.add_codes("meiyou", 2, "美柚批次")
assert all(c.startswith("MY-") for c in cmy), cmy
ok, msg, _ = t.redeem("meiyou", cmy[0], "m-1")
assert ok, msg
ok, msg, _ = t.redeem("hongguo", cmy[1], "m-2")
assert not ok and msg == "激活码不存在", (ok, msg)
ok, msg, _ = t.redeem("meiyou", codes[1], "m-3")
assert not ok and msg == "激活码不存在", (ok, msg)
assert t.stats("meiyou") == (2, 1, 1), t.stats("meiyou")
assert t.stats("hongguo") == (3, 1, 2), t.stats("hongguo")
assert t.stats() == (5, 2, 3), t.stats()
assert len(t.list_codes("meiyou", 10)) == 2 and len(t.list_codes(None, 10)) == 5

# 新建项目 + 启停
t.create_project("testapp", "测试App", "TT")
assert t.get_project("testapp")[2] == "TT"
ct = t.add_codes("testapp", 1, "")
assert ct[0].startswith("TT-"), ct
assert t.set_project_enabled("testapp", False) is True
assert t.get_project("testapp")[4] == 0
assert t.set_project_enabled("testapp", True) is True
assert t.set_project_enabled("nope", True) is False

# 一机一码：发码时绑定设备号，只有该设备能激活，且一次性
cb = t.add_codes("testapp", 2, "绑定", devices=["Dev-A", "Dev-B"])
assert len(cb) == 2 and cb[0].startswith("TT-"), cb
ok, msg, _ = t.redeem("testapp", cb[0], "dev-x")
assert not ok and msg == "该激活码与当前设备不匹配", (ok, msg)
ok, msg, token = t.redeem("testapp", cb[0], "DEV-A")
assert ok and token, (ok, msg)
ok, msg, _ = t.redeem("testapp", cb[0], "Dev-A")
assert not ok and msg == "该激活码已被使用", (ok, msg)
bound_row = [r for r in t.list_codes("testapp", 10) if r[0] == cb[1]][0]
assert bound_row[5] == "dev-b" and bound_row[4] is None, bound_row
assert t.stats("testapp") == (3, 1, 2), t.stats("testapp")

# 老库升级路径：已有 codes 表无 project 列时 init_db 能补列并给旧码归到 hongguo
DB.execute("ALTER TABLE codes RENAME TO codes_old")
DB.execute("CREATE TABLE codes (code TEXT PRIMARY KEY, note TEXT NOT NULL DEFAULT '', "
           "created_at INTEGER NOT NULL, used_at INTEGER, device_id TEXT, token TEXT)")
DB.execute("INSERT INTO codes (code, note, created_at) VALUES ('HG-AAAA-BBBB', 'old', 1)")
DB.commit()
t.init_db()
ok, msg, _ = t.redeem("hongguo", "HG-AAAA-BBBB", "old-dev")
assert ok, (ok, msg)
assert t.stats("hongguo") == (1, 1, 0), t.stats("hongguo")

exp = int(time.time()) + 3600
t.create_session("hash1", exp)
assert t.session_expiry("hash1") == exp
t.create_session("hash1", exp + 10)  # upsert
assert t.session_expiry("hash1") == exp + 10
t.create_session("old", int(time.time()) - 5)
assert t.session_expiry("old") is None
t.delete_session("hash1")
assert t.session_expiry("hash1") is None
print("ALL PASS", codes, cmy, t.stats())
