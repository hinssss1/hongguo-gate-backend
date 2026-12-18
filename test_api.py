#!/usr/bin/env python3
"""后端集成自测：python test_api.py（无第三方依赖，使用临时数据库）"""
import json
import os
import re
import sys
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request

import app

CODE_RE = re.compile(r"HG-[0-9ABCDEFGHJKMNPQRSTVWXYZ]{4}-[0-9ABCDEFGHJKMNPQRSTVWXYZ]{4}")


def post_json(url, obj):
    data = json.dumps(obj).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return r.status, json.loads(r.read().decode("utf-8"))


def post_form(url, obj):
    data = urllib.parse.urlencode(obj).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/x-www-form-urlencoded"}
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8")


def get_status(url):
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            return r.status, r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8")


def main():
    tmp = tempfile.mkdtemp(prefix="hggate-test-")
    db = os.path.join(tmp, "codes.db")
    token = "test-admin-token"
    srv = app.make_server("127.0.0.1", 0, db, admin_token=token, rate_limit=1000, rate_window=60)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = "http://127.0.0.1:%d" % port

    # 1. healthz
    status, body = get_status(base + "/healthz")
    assert status == 200 and json.loads(body)["ok"] is True, body
    print("PASS healthz")

    # 2. admin unauthorized
    status, _ = get_status(base + "/admin?token=wrong")
    assert status == 403, status
    status, _ = post_form(base + "/admin/add", {"token": "wrong", "count": "1", "note": "x"})
    assert status == 403, status
    print("PASS admin auth")

    # 3. admin add codes
    status, page = post_form(base + "/admin/add", {"token": token, "count": "3", "note": "selftest"})
    assert status == 200, status
    codes = sorted(set(CODE_RE.findall(page)))
    assert len(codes) == 3, codes
    print("PASS admin add:", codes)

    # 4. admin list page shows codes
    status, page = get_status(base + "/admin?token=" + token)
    assert status == 200 and all(c in page for c in codes)
    print("PASS admin page")

    # 5. activate unused
    status, r = post_json(base + "/api/activate", {"code": codes[0], "device_id": "dev-A"})
    assert status == 200 and r["ok"] is True and r["message"] == "激活成功" and r.get("token"), r
    print("PASS activate:", r["message"])

    # 6. replay same code
    status, r = post_json(base + "/api/activate", {"code": codes[0], "device_id": "dev-B"})
    assert r["ok"] is False and r["message"] == "该激活码已被使用", r
    print("PASS replay rejected:", r["message"])

    # 7. valid-format code not in db
    status, r = post_json(base + "/api/activate", {"code": "HG-0000-062X", "device_id": "dev-A"})
    assert r["ok"] is False and r["message"] == "激活码不存在", r
    print("PASS unknown rejected:", r["message"])

    # 8. malformed
    status, r = post_json(base + "/api/activate", {"code": "abc", "device_id": "dev-A"})
    assert r["ok"] is False and r["message"] == "激活码格式不正确", r
    print("PASS malformed rejected:", r["message"])

    # 9. concurrent redeem of codes[1]: only one succeeds
    results = []
    lock = threading.Lock()

    def worker(i):
        try:
            _, resp = post_json(base + "/api/activate", {"code": codes[1], "device_id": "dev-%d" % i})
        except Exception as e:  # noqa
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

    # 10. stats
    total, used, unused = app.stats(db)
    assert (total, used, unused) == (3, 2, 1), (total, used, unused)
    print("PASS stats:", total, used, unused)

    srv.shutdown()
    print("ALL TESTS PASSED")


if __name__ == "__main__":
    main()
