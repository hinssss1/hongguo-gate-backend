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

    # 16b. multi-project: default projects seeded
    projects = app.list_projects(db)
    slugs = [p[0] for p in projects]
    assert "hongguo" in slugs and "meiyou" in slugs, slugs
    print("PASS default projects:", slugs)

    # 16c. admin creates a new project
    status, hdrs, _, _ = admin.request(
        "POST", "/admin/project/add",
        form={"csrf": csrf, "name": "测试App", "slug": "testapp", "prefix": "TT"},
    )
    assert status == 303 and hdrs.get("location") == "/admin?p=testapp", (status, hdrs)
    status, _, _, _ = admin.request(
        "POST", "/admin/project/add",
        form={"csrf": csrf, "name": "dup", "slug": "testapp", "prefix": "ZZ"},
    )
    assert status == 400, status  # duplicate slug
    status, _, _, _ = admin.request(
        "POST", "/admin/project/add",
        form={"csrf": csrf, "name": "dup", "slug": "dup", "prefix": "TT"},
    )
    assert status == 400, status  # duplicate prefix
    status, _, page, _ = admin.request("GET", "/admin?p=testapp")
    assert status == 200 and "测试App" in page and "/api/" in page, status
    print("PASS admin create project")

    # 16d. admin adds codes to project meiyou
    status, _, page, _ = admin.request(
        "POST", "/admin/add",
        form={"csrf": csrf, "count": "2", "note": "美柚批次", "project": "meiyou"},
    )
    assert status == 200, status
    codes_my = sorted(set(re.findall(
        r"MY-[0-9ABCDEFGHJKMNPQRSTVWXYZ]{4}-[0-9ABCDEFGHJKMNPQRSTVWXYZ]{4}", page)))
    assert len(codes_my) == 2, codes_my
    status, _, _, _ = admin.request(
        "POST", "/admin/add", form={"csrf": csrf, "count": "1", "note": "x", "project": "nope"})
    assert status == 400, status  # unknown project
    print("PASS admin add to project:", codes_my)

    def activate_at(path, code, dev):
        s, _, b, _ = api.request("POST", path, json_body={"code": code, "device_id": dev})
        return s, json.loads(b)

    # 16e. project-scoped activation
    status, r = activate_at("/api/meiyou/activate", codes_my[0], "dev-MY-1")
    assert status == 200 and r["ok"] is True and r.get("token"), r
    status, r = activate_at("/api/meiyou/activate", codes_my[0], "dev-MY-2")
    assert status == 200 and r["ok"] is False and r["message"] == "该激活码已被使用", r
    status, r = activate_at("/api/meiyou/activate", "MY-0000-0000", "dev-MY-3")
    assert status == 200 and r["ok"] is False and r["message"] == "激活码不存在", r
    print("PASS /api/meiyou/activate")

    # 16f. isolation: wrong prefix / wrong endpoint
    status, r = activate_at("/api/meiyou/activate", codes[2], "dev-A")
    assert status == 200 and r["ok"] is False and r["message"] == "激活码格式不正确", r
    status, r = activate_at("/api/activate", codes_my[1], "dev-A")
    assert status == 200 and r["ok"] is False and r["message"] == "激活码格式不正确", r
    status, r = activate_at("/api/nope/activate", codes[2], "dev-A")
    assert status == 404 and r["ok"] is False, (status, r)
    print("PASS project isolation")

    # 16g. disabled project refuses activation
    status, hdrs, _, _ = admin.request(
        "POST", "/admin/project/toggle", form={"csrf": csrf, "slug": "meiyou", "enabled": "0"})
    assert status == 303, status
    status, r = activate_at("/api/meiyou/activate", codes_my[1], "dev-MY-4")
    assert status == 403 and r["ok"] is False, (status, r)
    admin.request("POST", "/admin/project/toggle",
                  form={"csrf": csrf, "slug": "meiyou", "enabled": "1"})
    status, r = activate_at("/api/meiyou/activate", codes_my[1], "dev-MY-5")
    assert status == 200 and r["ok"] is True, r
    print("PASS disabled project refuses activation")

    # 16h. per-project stats
    assert app.stats(db, "meiyou") == (2, 2, 0), app.stats(db, "meiyou")
    assert app.stats(db, "hongguo") == (3, 2, 1), app.stats(db, "hongguo")
    print("PASS per-project stats")

    # 16i. device-bound codes (一机一码): only the bound device can activate, once
    status, _, page, _ = admin.request(
        "POST", "/admin/add",
        form={"csrf": csrf, "count": "5", "note": "一机一码", "project": "meiyou",
              "devices": "Dev-Bound-A\nDev-Bound-B\n"},
    )
    assert status == 200, status
    bound_codes = re.findall(r"MY-[0-9ABCDEFGHJKMNPQRSTVWXYZ]{4}-[0-9ABCDEFGHJKMNPQRSTVWXYZ]{4}", page)
    assert len(bound_codes) == 2, bound_codes  # count ignored when devices given
    assert "dev-bound-a" in page and "dev-bound-b" in page, page[:400]
    status, r = activate_at("/api/meiyou/activate", bound_codes[0], "dev-other")
    assert status == 200 and r["ok"] is False and r["message"] == "该激活码与当前设备不匹配", r
    status, r = activate_at("/api/meiyou/activate", bound_codes[0], "DEV-BOUND-A")
    assert status == 200 and r["ok"] is True and r.get("token"), r
    status, r = activate_at("/api/meiyou/activate", bound_codes[0], "dev-bound-a")
    assert status == 200 and r["ok"] is False and r["message"] == "该激活码已被使用", r
    status, r = activate_at("/api/meiyou/activate", bound_codes[1], "dev-bound-b")
    assert status == 200 and r["ok"] is True, r
    assert app.stats(db, "meiyou") == (4, 4, 0), app.stats(db, "meiyou")
    print("PASS device-bound codes")

    # 16j. verify / reset / delete（联网校验 + 解绑 + 作废）
    def verify_at(path, code, dev, token):
        s, _, b, _ = api.request("POST", path, json_body={"code": code, "device_id": dev, "token": token})
        return s, json.loads(b)

    status, _, page, _ = admin.request(
        "POST", "/admin/add", form={"csrf": csrf, "count": "1", "note": "verify", "project": "hongguo"})
    assert status == 200, status
    vcode = re.findall(r"HG-[0-9ABCDEFGHJKMNPQRSTVWXYZ]{4}-[0-9ABCDEFGHJKMNPQRSTVWXYZ]{4}", page)[0]
    status, r = verify_at("/api/hongguo/verify", vcode, "dev-v1", "nope")
    assert status == 200 and r["ok"] is False and r["message"] == "该激活码尚未激活", r
    status, r = activate_at("/api/hongguo/activate", vcode, "dev-v1")
    assert status == 200 and r["ok"] is True and r.get("token"), r
    vtoken = r["token"]
    status, r = verify_at("/api/hongguo/verify", vcode, "dev-v1", vtoken)
    assert status == 200 and r["ok"] is True, r
    status, r = verify_at("/api/verify", vcode, "dev-v1", vtoken)
    assert status == 200 and r["ok"] is True, r
    status, r = verify_at("/api/hongguo/verify", vcode, "dev-v2", vtoken)
    assert status == 200 and r["ok"] is False and r["message"] == "该激活码已绑定其他设备", r
    status, r = verify_at("/api/hongguo/verify", vcode, "dev-v1", "bad-token")
    assert status == 200 and r["ok"] is False and r["message"] == "激活凭证无效", r
    status, r = verify_at("/api/hongguo/verify", "HG-0000-0000", "dev-v1", vtoken)
    assert status == 200 and r["ok"] is False and r["message"] == "激活码不存在", r
    status, hdrs, _, _ = admin.request(
        "POST", "/admin/reset", form={"csrf": csrf, "code": vcode, "project": "hongguo"})
    assert status == 303 and hdrs.get("location") == "/admin?p=hongguo", (status, hdrs)
    status, r = verify_at("/api/hongguo/verify", vcode, "dev-v1", vtoken)
    assert status == 200 and r["ok"] is False and r["message"] == "该激活码尚未激活", r
    status, r = activate_at("/api/hongguo/activate", vcode, "dev-v2")
    assert status == 200 and r["ok"] is True, r
    status, hdrs, _, _ = admin.request(
        "POST", "/admin/delete", form={"csrf": csrf, "code": vcode, "project": "hongguo"})
    assert status == 303 and hdrs.get("location") == "/admin?p=hongguo", (status, hdrs)
    status, r = verify_at("/api/hongguo/verify", vcode, "dev-v2", "x")
    assert status == 200 and r["ok"] is False and r["message"] == "激活码不存在", r
    status, r = activate_at("/api/hongguo/activate", vcode, "dev-v3")
    assert status == 200 and r["ok"] is False and r["message"] == "激活码不存在", r
    status, _, _, _ = admin.request(
        "POST", "/admin/reset", form={"csrf": "bad", "code": vcode, "project": "hongguo"})
    assert status == 403, status
    print("PASS verify / reset / delete")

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
