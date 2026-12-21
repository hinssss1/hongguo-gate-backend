"""Moonbase 版 app.py 多项目路由自测（本地 SQLite 模式）：python test_app.py"""
import base64
import hashlib
import os
import re
import tempfile

TMP = tempfile.mkdtemp(prefix="moonbase-app-test-")
os.environ["HG_DB"] = os.path.join(TMP, "codes.db")
os.environ["HG_ADMIN_USER"] = "admin"
os.environ["HG_COOKIE_SECURE"] = "0"
os.environ.pop("TURSO_AUTH_TOKEN", None)
os.environ.pop("TURSO_DATABASE_URL", None)
os.environ.pop("DATABASE_URL", None)

PASSWORD = "test-password-123"
_salt = b"testsalt-1234"
_dk = hashlib.pbkdf2_hmac("sha256", PASSWORD.encode(), _salt, 100000)
os.environ["HG_ADMIN_PASSWORD_HASH"] = "pbkdf2_sha256$100000$%s$%s" % (
    base64.b64encode(_salt).decode(), base64.b64encode(_dk).decode())

import app as mb  # noqa: E402

client = mb.app.test_client()

# 1. healthz
r = client.get("/healthz")
assert r.status_code == 200 and r.get_json()["storage"] == "sqlite", r.get_json()
print("PASS healthz")

# 2. admin requires login
r = client.get("/admin")
assert r.status_code == 302 and "/admin/login" in r.headers["Location"], r.status_code
r = client.post("/admin/login", data={"username": "admin", "password": PASSWORD})
assert r.status_code == 302 and r.headers["Location"] == "/admin", r.status_code
page = client.get("/admin").get_data(as_text=True)
assert "新建项目" in page and "生成激活码" in page, page[:200]
m = re.search(r'name="csrf" value="([^"]+)"', page)
assert m, page[:400]
csrf = m.group(1)
print("PASS login + admin page")

# 3. 默认项目可用
assert "红果" in page and "美柚" in page, page[:400]

# 4. 新建项目
r = client.post("/admin/project/add", data={"csrf": csrf, "name": "测试App", "slug": "testapp", "prefix": "TT"})
assert r.status_code == 303 and r.headers["Location"] == "/admin?p=testapp", r.status_code
r = client.post("/admin/project/add", data={"csrf": csrf, "name": "dup", "slug": "testapp", "prefix": "ZZ"})
assert r.status_code == 400, r.status_code
r = client.post("/admin/project/add", data={"csrf": csrf, "name": "dup", "slug": "dup", "prefix": "TT"})
assert r.status_code == 400, r.status_code
print("PASS project add")

# 5. 给项目发码（表单 & JSON 都支持）
r = client.post("/admin/add", data={"csrf": csrf, "count": "2", "note": "批次", "project": "testapp"})
assert r.status_code == 200, r.status_code
codes_tt = sorted(set(re.findall(r"TT-[0-9ABCDEFGHJKMNPQRSTVWXYZ]{4}-[0-9ABCDEFGHJKMNPQRSTVWXYZ]{4}",
                                 r.get_data(as_text=True))))
assert len(codes_tt) == 2, codes_tt
r = client.post("/admin/add", json={"csrf": csrf, "count": 1, "note": "json", "project": "meiyou"})
assert r.status_code == 200, r.status_code
codes_my = sorted(set(re.findall(r"MY-[0-9ABCDEFGHJKMNPQRSTVWXYZ]{4}-[0-9ABCDEFGHJKMNPQRSTVWXYZ]{4}",
                                 r.get_data(as_text=True))))
assert len(codes_my) == 1, codes_my
r = client.post("/admin/add", data={"csrf": csrf, "count": "1", "note": "x", "project": "nope"})
assert r.status_code == 400, r.status_code
print("PASS add codes per project:", codes_tt, codes_my)

# 6. 按项目核销
r = client.post("/api/testapp/activate", json={"code": codes_tt[0], "device_id": "dev-1"})
j = r.get_json()
assert r.status_code == 200 and j["ok"] is True and j["token"], j
r = client.post("/api/testapp/activate", json={"code": codes_tt[0], "device_id": "dev-2"})
assert r.get_json()["message"] == "该激活码已被使用", r.get_json()
print("PASS /api/testapp/activate")

# 7. 隔离：错前缀 / 错接口 / 不存在项目
r = client.post("/api/testapp/activate", json={"code": codes_my[0], "device_id": "dev-1"})
assert r.status_code == 200 and r.get_json()["message"] == "激活码格式不正确", r.get_json()
r = client.post("/api/activate", json={"code": codes_my[0], "device_id": "dev-1"})
assert r.status_code == 200 and r.get_json()["message"] == "激活码格式不正确", r.get_json()
r = client.post("/api/meiyou/activate", json={"code": codes_tt[1], "device_id": "dev-1"})
assert r.status_code == 200 and r.get_json()["message"] == "激活码格式不正确", r.get_json()
r = client.post("/api/nope/activate", json={"code": codes_tt[1], "device_id": "dev-1"})
assert r.status_code == 404 and r.get_json()["ok"] is False, r.status_code
print("PASS isolation")

# 8. /api/activate 默认走 hongguo
r = client.post("/admin/add", data={"csrf": csrf, "count": "1", "note": "hg", "project": "hongguo"})
page = r.get_data(as_text=True)
codes_hg = sorted(set(re.findall(r"HG-[0-9ABCDEFGHJKMNPQRSTVWXYZ]{4}-[0-9ABCDEFGHJKMNPQRSTVWXYZ]{4}", page)))
r = client.post("/api/activate", json={"code": codes_hg[0], "device_id": "dev-hg"})
assert r.get_json()["ok"] is True, r.get_json()
print("PASS legacy /api/activate -> hongguo")

# 9. 停用项目拒激活
r = client.post("/admin/project/toggle", data={"csrf": csrf, "slug": "meiyou", "enabled": "0"})
assert r.status_code == 303, r.status_code
r = client.post("/api/meiyou/activate", json={"code": codes_my[0], "device_id": "dev-1"})
assert r.status_code == 403 and r.get_json()["ok"] is False, r.status_code
client.post("/admin/project/toggle", data={"csrf": csrf, "slug": "meiyou", "enabled": "1"})
r = client.post("/api/meiyou/activate", json={"code": codes_my[0], "device_id": "dev-1"})
assert r.get_json()["ok"] is True, r.get_json()
print("PASS project toggle")

# 10. 分项目统计
page = client.get("/admin?p=meiyou").get_data(as_text=True)
assert "总数 <b>1</b>" in page and "已使用 <b>1</b>" in page, page[:300]
print("PASS per-project stats view")

# 11. 一机一码：发码时绑定设备号（表单每行一个 / JSON 数组）
r = client.post("/admin/add", data={"csrf": csrf, "count": "9", "note": "绑定", "project": "testapp",
                                    "devices": "Dev-X1\nDev-X2\n"})
assert r.status_code == 200, r.status_code
page = r.get_data(as_text=True)
codes_bind = re.findall(r"TT-[0-9ABCDEFGHJKMNPQRSTVWXYZ]{4}-[0-9ABCDEFGHJKMNPQRSTVWXYZ]{4}", page)
assert len(codes_bind) == 2, codes_bind  # count 被设备行数覆盖
assert "dev-x1" in page and "dev-x2" in page, page[:400]
r = client.post("/api/testapp/activate", json={"code": codes_bind[0], "device_id": "dev-other"})
assert r.get_json()["message"] == "该激活码与当前设备不匹配", r.get_json()
r = client.post("/api/testapp/activate", json={"code": codes_bind[0], "device_id": "DEV-X1"})
assert r.get_json()["ok"] is True and r.get_json()["token"], r.get_json()
r = client.post("/api/testapp/activate", json={"code": codes_bind[0], "device_id": "Dev-X1"})
assert r.get_json()["message"] == "该激活码已被使用", r.get_json()
r = client.post("/admin/add", json={"csrf": csrf, "count": 3, "project": "meiyou",
                                    "devices": ["Dev-J1"]})
page = r.get_data(as_text=True)
codes_j = re.findall(r"MY-[0-9ABCDEFGHJKMNPQRSTVWXYZ]{4}-[0-9ABCDEFGHJKMNPQRSTVWXYZ]{4}", page)
assert len(codes_j) == 1, codes_j
r = client.post("/api/meiyou/activate", json={"code": codes_j[0], "device_id": "dev-j1"})
assert r.get_json()["ok"] is True, r.get_json()
print("PASS device-bound codes")

# 12. 联网校验 verify + 管理页解绑 / 作废 + 默认项目含连连看
assert "连连看" in page or "连连看" in client.get("/admin").get_data(as_text=True)
r = client.post("/api/testapp/verify", json={"code": codes_tt[1], "device_id": "dev-v", "token": "x"})
assert r.status_code == 200 and r.get_json()["ok"] is False and r.get_json()["message"] == "该激活码尚未激活", r.get_json()
r = client.post("/api/testapp/activate", json={"code": codes_tt[1], "device_id": "dev-v"})
j = r.get_json()
assert j["ok"] is True and j.get("token"), j
vtoken = j["token"]
r = client.post("/api/testapp/verify", json={"code": codes_tt[1], "device_id": "dev-v", "token": vtoken})
assert r.get_json()["ok"] is True, r.get_json()
r = client.post("/api/testapp/verify", json={"code": codes_tt[1], "device_id": "dev-other", "token": vtoken})
assert r.get_json()["ok"] is False and r.get_json()["message"] == "该激活码已绑定其他设备", r.get_json()
r = client.post("/api/testapp/verify", json={"code": codes_tt[1], "device_id": "dev-v", "token": "bad"})
assert r.get_json()["ok"] is False and r.get_json()["message"] == "激活凭证无效", r.get_json()
r = client.post("/api/testapp/verify", json={"code": "TT-0000-0000", "device_id": "dev-v", "token": vtoken})
assert r.get_json()["ok"] is False and r.get_json()["message"] == "激活码不存在", r.get_json()
r = client.post("/admin/reset", data={"csrf": csrf, "code": codes_tt[1], "project": "testapp"})
assert r.status_code == 303, r.status_code
r = client.post("/api/testapp/verify", json={"code": codes_tt[1], "device_id": "dev-v", "token": vtoken})
assert r.get_json()["ok"] is False and r.get_json()["message"] == "该激活码尚未激活", r.get_json()
r = client.post("/api/testapp/activate", json={"code": codes_tt[1], "device_id": "dev-new"})
assert r.get_json()["ok"] is True, r.get_json()
newtoken = r.get_json()["token"]
r = client.post("/admin/delete", data={"csrf": csrf, "code": codes_tt[1], "project": "testapp"})
assert r.status_code == 303, r.status_code
r = client.post("/api/testapp/verify", json={"code": codes_tt[1], "device_id": "dev-new", "token": newtoken})
assert r.get_json()["ok"] is False and r.get_json()["message"] == "激活码不存在", r.get_json()
r = client.post("/admin/reset", data={"csrf": "bad", "code": codes_tt[0], "project": "testapp"})
assert r.status_code == 403, r.status_code
r = client.post("/admin/delete", data={"csrf": "bad", "code": codes_tt[0], "project": "testapp"})
assert r.status_code == 403, r.status_code
page = client.get("/admin").get_data(as_text=True)
assert "/admin/reset" in page and "/admin/delete" in page and "解绑" in page and "作废" in page
print("PASS verify + reset + delete")
print("ALL TESTS PASSED")
