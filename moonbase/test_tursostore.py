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
codes = t.add_codes(3, "批次1")
assert len(codes) == 3 and len(set(codes)) == 3, codes
assert t.stats() == (3, 0, 3), t.stats()
ok, msg, token = t.redeem(codes[0], "device-1")
assert ok and msg == "激活成功" and token, (ok, msg, token)
ok, msg, token = t.redeem(codes[0], "device-2")
assert not ok and msg == "该激活码已被使用" and token is None
ok, msg, token = t.redeem("HG-XXXX-XXXX", "d")
assert not ok and msg == "激活码不存在"
assert t.stats() == (3, 1, 2)
rows = t.list_codes(10)
assert len(rows) == 3 and rows[-1][0] == codes[0] and rows[-1][4] == "device-1", rows
exp = int(time.time()) + 3600
t.create_session("hash1", exp)
assert t.session_expiry("hash1") == exp
t.create_session("hash1", exp + 10)  # upsert
assert t.session_expiry("hash1") == exp + 10
t.create_session("old", int(time.time()) - 5)
assert t.session_expiry("old") is None
t.delete_session("hash1")
assert t.session_expiry("hash1") is None
print("ALL PASS", codes, t.stats())
