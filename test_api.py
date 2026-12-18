#!/usr/bin/env python3
"""后端集成自测：python test_api.py（无第三方依赖，使用临时数据库）"""
import http.client
import json
import os
import re
import tempfile
import threading
import urllib.parse

import app

CODE_RE = re.compile(r"HG-[0-9ABCDEFGHJKMNPQRSTVWXYZ]{4}-[0-9ABCDEFGHJKMNPQRSTVWXYZ]{4}")

ADMIN_USER = "admin"
ADMIN_PASSWORD = "S3cure-pass-2026"


class Client:
    """极简 HTTP 客户端：保留管理会话 Cookie，不自动跟随重定向。"""

    def __init__(self, port):
        self.port = port
        self.cookie = ""

    def request(self, method, path, form=None, json_body=None, cookie=None, headers=None):
        h = dict(headers or {})
        body = None
        if json_body is not None:
            body = json.dumps(json_body).encode("utf-8")
            h.setdefault("Content-Type", "application/json")
        elif form is not None:
            body = urllib.parse.urlencode(form).encode("utf-8")
            h.setdefault("Content-Type", "application/x-www-form-urlencoded")
        ck = self.cookie if cookie is None else cookie
        if ck:
            h["Cookie"] = ck
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        conn.request(method, path, body=body, headers=h)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8", "replace")
        set_cookie = resp.getheader("Set-Cookie")
        if set_cookie and cookie is None:
            pair = set_cookie.split(";", 1)[0]
            if "Max-Age=0" in set_cookie or pair.endswith("="):
                self.cookie = ""
            else:
                self.cookie = pair
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        status = resp.status
        conn.close()
        return status, hdrs, data, set_cookie


def main():
    tmp = tempfile.mkdtemp(prefix="hggate-test-")
    db = os.path.join(tmp, "codes.db")
    pw_hash = app.hash_password(ADMIN_PASSWORD)
    srv = app.make_server(
        "127.0.0.1", 0, db,
        admin_user=ADMIN_USER, admin_password_hash=pw_hash,
        rate_limit=1000, rate_window=60, login_max_failures=5, login_window=300,
    )
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    # 1. healthz
    c = Client(port)
    status, _, body, _ = c.request("GET", "/healthz")
    assert status == 200 and json.loads(body)["ok"] is True, body
    print("PASS healthz")

    # 2. /admin requires login
    admin = Client(port)
    status, hdrs, _, _ = admin.request("GET", "/admin")
    assert status == 303 and hdrs.get("location") == "/admin/login", (status, hdrs)
    print("PASS /admin requires login")

    # 3. login page + security headers
    status, hdrs, page, _ = admin.request("GET", "/admin/login")
    assert status == 200 and 'name="password"' in page and 'name="username"' in page
    assert hdrs.get("x-frame-options") == "DENY", hdrs
    assert "default-src 'none'" in hdrs.get("content-security-policy", ""), hdrs
    print("PASS login page + security headers")

    # 4. wrong password rejected
    status, _, page, setc = admin.request(
        "POST", "/admin/login", form={"username": ADMIN_USER, "password": "wrong-password"}
    )
    assert status == 401 and "用户名或密码错误" in page and admin.cookie == "" and setc is None, (status, setc)
    print("PASS wrong password rejected")

    # 5. /admin/add without session rejected
    anon = Client(port)
    status, hdrs, _, _ = anon.request("POST", "/admin/add", form={"csrf": "x", "count": "3", "note": "x"})
    assert status == 303 and hdrs.get("location") == "/admin/login", (status, hdrs)
    print("PASS /admin/add requires login")

    # 6. login success + cookie flags
    status, hdrs, _, setc = admin.request(
        "POST", "/admin/login", form={"username": ADMIN_USER, "password": ADMIN_PASSWORD}
    )
    assert status == 303 and hdrs.get("location") == "/admin", (status, hdrs)
    assert admin.cookie.startswith("hg_admin_session="), admin.cookie
    assert setc and "HttpOnly" in setc and "SameSite=Strict" in setc and "Path=/admin" in setc, setc
    print("PASS login success + cookie flags")

    # 7. admin page + csrf token
    status, hdrs, page, _ = admin.request("GET", "/admin")
    assert status == 200 and "生成激活码" in page, status
    assert "content-security-policy" in hdrs
    m = re.search(r'name="csrf" value="([^"]+)"', page)
    assert m, page[:300]
    csrf = m.group(1)
    print("PASS admin page + csrf")

    # 8. csrf required for add
    status, _, _, _ = admin.request(
        "POST", "/admin/add", form={"csrf": "bad-token", "count": "3", "note": "selftest"}
    )
    assert status == 403, status
    print("PASS csrf check")

    # 9. add codes
    status, _, page, _ = admin.request(
        "POST", "/admin/add", form={"csrf": csrf, "count": "3", "note": "selftest"}
    )
    assert status == 200, status
    codes = sorted(set(CODE_RE.findall(page)))
    assert len(codes) == 3, codes
    print("PASS admin add:", codes)

    # 10. admin page lists codes
    status, _, page, _ = admin.request("GET", "/admin")
    assert status == 200 and all(code in page for code in codes)
    print("PASS admin page lists codes")

    api = Client(port)

    def activate(code, dev):
        s, _, b, _ = api.request("POST", "/api/activate", json_body={"code": code, "device_id": dev})
        return s, json.loads(b)

    # 11. activate unused
    status, r = activate(codes[0], "dev-A")
    assert status == 200 and r["ok"] is True and r["message"] == "激活成功" and r.get("token"), r
    print("PASS activate:", r["message"])

    # 12. replay same code
    status, r = activate(codes[0], "dev-B")
    assert r["ok"] is False and r["message"] == "该激活码已被使用", r
    print("PASS replay rejected:", r["message"])

    # 13. valid-format code not in db
    status, r = activate("HG-0000-062X", "dev-A")
    assert r["ok"] is False and r["message"] == "激活码不存在", r
    print("PASS unknown rejected:", r["message"])

    # 14. malformed
    status, r = activate("abc", "dev-A")
    assert r["ok"] is False and r["message"] == "激活码格式不正确", r
    print("PASS malformed rejected:", r["message"])

    # 15. concurrent redeem of codes[1]: only one succeeds
    results = []
    lock = threading.Lock()

    def worker(i):
        wc = Client(port)
        try:
            _s, _, b, _ = wc.request("POST", "/api/activate", json_body={"code": codes[1], "device_id": "dev-%d" % i})
            resp = json.loads(b)
        except Exception as e:  # noqa: BLE001
            resp = {"ok": False, "message": "exception: %s" % e}
        with lock:
            results.append(resp)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    ok_count = sum(1 for r in results if r.get("ok") is True)
    used_count = sum(1 for r in results if r.get("message") == "该激活码已被使用")
    assert ok_count == 1 and used_count == 7, results
    print("PASS concurrent redeem: 1 ok, 7 already_used")

    # 16. stats
    total, used, unused = app.stats(db)
    assert (total, used, unused) == (3, 2, 1), (total, used, unused)
    print("PASS stats:", total, used, unused)

    # 17. logout requires csrf
    status, _, _, _ = admin.request("POST", "/admin/logout", form={"csrf": "bad-token"})
    assert status == 403, status

    old_cookie = admin.cookie
    status, hdrs, _, setc = admin.request("POST", "/admin/logout", form={"csrf": csrf})
    assert status == 303 and hdrs.get("location") == "/admin/login", (status, hdrs)
    assert setc and "Max-Age=0" in setc, setc
    assert admin.cookie == ""
    status, hdrs, _, _ = admin.request("GET", "/admin", cookie=old_cookie)
    assert status == 303 and hdrs.get("location") == "/admin/login", (status, hdrs)
    print("PASS logout invalidates session")

    # 18. login throttle: 5 failures then even correct password is blocked
    thr = Client(port)
    for i in range(5):
        s, _, _, _ = thr.request(
            "POST", "/admin/login", form={"username": ADMIN_USER, "password": "wrong-password"}
        )
        assert s == 401, (i, s)
    s, _, b, _ = thr.request(
        "POST", "/admin/login", form={"username": ADMIN_USER, "password": ADMIN_PASSWORD}
    )
    assert s == 429 and "尝试次数过多" in b, (s, b[:200])
    print("PASS login throttle")

    srv.shutdown()
    srv.server_close()

    # 19. admin disabled without password
    srv2 = app.make_server("127.0.0.1", 0, db, admin_password_hash="")
    port2 = srv2.server_address[1]
    threading.Thread(target=srv2.serve_forever, daemon=True).start()
    c2 = Client(port2)
    s, _, _, _ = c2.request("GET", "/admin")
    assert s == 404, s
    s, _, _, _ = c2.request("GET", "/admin/login")
    assert s == 404, s
    srv2.shutdown()
    srv2.server_close()
    print("PASS admin disabled without password")

    print("ALL TESTS PASSED")


if __name__ == "__main__":
    main()
